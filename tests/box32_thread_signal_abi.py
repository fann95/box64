# SPDX-License-Identifier: MIT
"""Exercise 32-bit thread outputs, TLS addends and both rt_sigaction entry points."""
import argparse
import os
from pathlib import Path
import resource
import re
import struct
import subprocess
import tempfile


def elf32(directory, name, source, imports=(), tls=False):
    assembly, obj = directory / (name + ".S"), directory / (name + ".o")
    offsets = sorted(set(re.findall(r"(\w+)-entry", source)))
    source = re.sub(r"(\w+)-entry", lambda m: "off_" + m[1], source)
    source += "\n".join(f".set off_{s}, {s}-entry" for s in offsets) + "\n"
    assembly.write_text(".intel_syntax noprefix\n.text\n" + source)
    subprocess.run(["clang", "-target", "i386-linux-gnu", "-c", str(assembly), "-o", str(obj)], check=True)
    raw = obj.read_bytes()
    shoff = struct.unpack_from("<I", raw, 32)[0]
    shsize, shnum, shstr = struct.unpack_from("<HHH", raw, 46)
    sections = [struct.unpack_from("<10I", raw, shoff + i * shsize) for i in range(shnum)]
    names = sections[shstr]
    strings = raw[names[4]:names[4] + names[5]]
    ti = next(i for i, s in enumerate(sections) if strings[s[0]:].split(b"\0", 1)[0] == b".text")
    text = sections[ti]
    code = raw[text[4]:text[4] + text[5]]
    labels = {}
    for section in sections:
        if section[1] in (4, 9) and section[7] == ti and section[5]:
            raise RuntimeError("Unresolved fixture relocation")
        if section[1] != 2:
            continue
        names = sections[section[6]]
        strings = raw[names[4]:names[4] + names[5]]
        for pos in range(section[4], section[4] + section[5], section[9]):
            label, value, size, info, other, index = struct.unpack_from("<IIIBBH", raw, pos)
            if index == ti:
                labels[strings[label:].split(b"\0", 1)[0].decode()] = value
    assert 0x1000 <= len(code) < 0x1F00
    base, image, strings = 0x8048000, bytearray(0x3000), bytearray(b"\0")
    image[0x1000:0x1000 + len(code)] = code

    def string(value):
        offset = len(strings)
        strings.extend(value.encode() + b"\0")
        return offset

    needed = [string(s) for s in ("libc.so.6", "libpthread.so.0")]
    relocations = []
    for index, symbol in enumerate(imports, 1):
        struct.pack_into("<IIIBBH", image, 0x800 + index * 16, string(symbol), 0, 0, 0x12, 0, 0)
        relocations.append((base + 0x1000 + labels["slot_" + symbol], index << 8 | 6))
    if tls:
        relocations += [(base + 0x1000 + labels["tpoff"], 14),
                        (base + 0x1000 + labels["tpoff32"], 37)]
    count = len(imports) + 1
    struct.pack_into("<III", image, 0xB00, 1, count, 1 if imports else 0)
    for index in range(count):
        struct.pack_into("<I", image, 0xB0C + index * 4, index + 1 if 0 < index < count - 1 else 0)
    for index, relocation in enumerate(relocations):
        struct.pack_into("<II", image, 0xD00 + index * 8, *relocation)
    image[0x600:0x600 + len(strings)] = strings
    dynamic = [(1, n) for n in needed] + [(5, base + 0x600), (10, len(strings)),
        (6, base + 0x800), (11, 16), (4, base + 0xB00),
        (17, base + 0xD00), (18, len(relocations) * 8), (19, 8), (0, 0)]
    for index, entry in enumerate(dynamic):
        struct.pack_into("<II", image, 0x400 + index * 8, *entry)
    headers = [(1, 0, 0x2000, 5, 4096), (1, 0x2000, 0x1000, 6, 4096),
               (2, 0x400, len(dynamic) * 8, 4, 4)]
    if tls:
        headers.append((7, 0x2F00, 16, 4, 4))
    struct.pack_into("<16sHHIIIIIHHHHHH", image, 0,
        b"\x7fELF\x01\x01\x01" + bytes(9), 2, 3, 1, base + 0x1000,
        52, 0, 0, 52, 32, len(headers), 0, 0, 0)
    for index, (kind, offset, size, flags, align) in enumerate(headers):
        struct.pack_into("<8I", image, 52 + index * 32,
                         kind, offset, base + offset, base + offset, size, size, flags, align)
    names = b"\0.dynamic\0.dynstr\0.dynsym\0.shstrtab\0"
    image[0xF00:0xF00 + len(names)] = names
    image.extend(bytes(5 * 40))
    struct.pack_into("<I", image, 32, 0x3000)
    struct.pack_into("<HHH", image, 46, 40, 5, 4)
    for index, (name_, kind, offset, size, link, info, entsize) in enumerate((
            (b".dynamic", 6, 0x400, len(dynamic) * 8, 2, 0, 8),
            (b".dynstr", 3, 0x600, len(strings), 0, 0, 0),
            (b".dynsym", 11, 0x800, count * 16, 2, 1, 16),
            (b".shstrtab", 3, 0xF00, len(names), 0, 0, 0)), 1):
        struct.pack_into("<10I", image, 0x3000 + index * 40,
                         names.index(name_), kind, 2, base + offset, offset, size, link, info, 4, entsize)
    path = directory / name
    path.write_bytes(image)
    path.chmod(0o700)
    return path


PREFIX = """
entry:
    call here
here:
    pop ebp
    sub ebp, 5
    and esp, -16
"""
SUFFIX = """
    xor ebx, ebx
    mov eax, 1
    int 0x80
failed:
    mov ebx, 1
    mov eax, 1
    int 0x80
.org 0x1000
"""

STACK = PREFIX + """
    lea eax, [ebp+attr-entry]
    push eax
    call dword ptr [ebp+slot_pthread_attr_init-entry]
    add esp, 4
    test eax, eax
    jnz failed
    push 0x20000
    push 0x580000
    lea eax, [ebp+attr-entry]
    push eax
    call dword ptr [ebp+slot_pthread_attr_setstack-entry]
    add esp, 12
    test eax, eax
    jnz failed
    lea eax, [ebp+stack_size-entry]
    push eax
    lea eax, [ebp+stack_addr-entry]
    push eax
    lea eax, [ebp+attr-entry]
    push eax
    call dword ptr [ebp+slot_pthread_attr_getstack-entry]
    add esp, 12
    test eax, eax
    jnz failed
    cmp dword ptr [ebp+stack_addr-entry], 0x580000
    jne failed
    cmp dword ptr [ebp+stack_size-entry], 0x20000
    jne failed
    cmp dword ptr [ebp+guard_addr-entry], 0x12345678
    jne failed
    cmp dword ptr [ebp+guard_size-entry], 0x76543210
    jne failed
    lea eax, [ebp+attr-entry]
    push eax
    call dword ptr [ebp+slot_pthread_attr_destroy-entry]
    add esp, 4
""" + SUFFIX + """
attr: .zero 64
stack_addr: .long 0
guard_addr: .long 0x12345678
stack_size: .long 0
guard_size: .long 0x76543210
slot_pthread_attr_init: .long 0
slot_pthread_attr_setstack: .long 0
slot_pthread_attr_getstack: .long 0
slot_pthread_attr_destroy: .long 0
"""

SIGNAL = PREFIX + """
    mov eax, 174
    mov ebx, 10
    lea ecx, [ebp+action-entry]
    lea edx, [ebp+old_action-entry]
    mov esi, 8
    int 0x80
    test eax, eax
    jnz failed
    cmp dword ptr [ebp+guard-entry], 0x12345678
    jne failed
    mov eax, 174
    mov ebx, 10
    xor ecx, ecx
    lea edx, [ebp+old_action-entry]
    mov esi, 8
    int 0x80
    test eax, eax
    jnz failed
    cmp dword ptr [ebp+old_action-entry], 1
    jne failed
    mov eax, 174
    xor ebx, ebx
    xor ecx, ecx
    xor edx, edx
    mov esi, 8
    int 0x80
    cmp eax, -22
    jne failed
    call dword ptr [ebp+slot___errno_location-entry]
    mov edi, eax
    mov dword ptr [edi], 0
    push 8
    push 0
    push 0
    push 0
    push 174
    call dword ptr [ebp+slot_syscall-entry]
    add esp, 20
    cmp eax, -1
    jne failed
    cmp dword ptr [edi], 22
    jne failed
""" + SUFFIX + """
action: .long 1,0,0,0,0
old_action: .zero 20
guard: .long 0x12345678
slot_syscall: .long 0
slot___errno_location: .long 0
"""

TLS = PREFIX + """
    mov eax, [ebp+tpoff-entry]
    add eax, [ebp+tpoff32-entry]
    cmp eax, 12
    jne failed
""" + SUFFIX + """
tpoff: .long 4
tpoff32: .long 8
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", nargs="?", type=Path, default=Path("build/box64"))
    args = parser.parse_args()
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    environment = {k: v for k, v in os.environ.items() if not k.startswith("BOX64_")}
    environment.update(BOX64_NORCFILES="1", BOX64_LOG="0", BOX64_NOBANNER="1", BOX64_DYNACACHE="0")
    failures = 0
    with tempfile.TemporaryDirectory(prefix="box32-abi-") as tmp:
        for name, source, imports, tls in (
                ("thread-stack", STACK, ["pthread_attr_init", "pthread_attr_setstack", "pthread_attr_getstack", "pthread_attr_destroy"], False),
                ("rt-sigaction", SIGNAL, ["syscall", "__errno_location"], False),
                ("tls-addends", TLS, [], True)):
            guest = elf32(Path(tmp), name, source, imports, tls)
            for engine in (0, 1):
                environment["BOX64_DYNAREC"] = str(engine)
                run = subprocess.run([str(args.binary.resolve()), str(guest)], env=environment,
                                     capture_output=True, timeout=15)
                failures += run.returncode != 0
                print(f"{name}, JIT={engine}: {'PASS' if run.returncode == 0 else 'FAIL'} ({run.returncode})")
                if run.returncode:
                    print((run.stdout + run.stderr).decode(errors="replace")[-1500:])
    raise SystemExit(bool(failures))


if __name__ == "__main__":
    main()
