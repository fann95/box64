# SPDX-License-Identifier: MIT
"""Check packed float-to-int results and MXCSR with aliased and distinct registers."""
import argparse
import math
import os
from pathlib import Path
import resource
import struct
import subprocess
import tempfile

from thread_cleanup_dso import elf


def cases():
    vectors = [
        [1.0] * 8, [1.5] * 8, [-1.5] * 8, [0.0] * 8,
        [float("nan")] * 8, [float("inf")] * 8,
        [2147483648.0] * 8, [-2147483648.0] * 8,
        [1e30] * 8, [-1e30] * 8,
        [1.5, 2.0, float("nan"), 2147483648.0, -1.5, 0.0, 3.0, 4.5],
    ]
    return [(v, 0x1F80 | rounding << 13) for v in vectors for rounding in range(4)] + [
        ([1.0] * 8, 0x1FA0),  # exception flags are sticky
    ]


def expected(values, csr, width, truncate):
    result, flags = [], csr
    mode = (csr >> 13) & 3
    for value in values[:width // 4]:
        if math.isfinite(value):
            rounded = math.trunc(value) if truncate else (round, math.floor, math.ceil, math.trunc)[mode](value)
        else:
            rounded = 1 << 31
        if not -(1 << 31) <= rounded < (1 << 31):
            result.append(-(1 << 31))
            flags |= 1
        else:
            result.append(rounded)
            if rounded != value:
                flags |= 0x20
    return struct.pack("<" + "i" * len(result), *result), flags


def fixture(directory, instruction, width, alias):
    register = "ymm" if width == 32 else "xmm"
    destination = register + ("0" if alias else "1")
    move = "vmovups" if instruction.startswith("v") else "movups"
    records = cases()
    body = f"""
entry:
    lea r13, [rip+inputs]
    lea r14, [rip+outputs]
    mov r12d, {len(records)}
next:
    ldmxcsr [r13+32]
    {move} {register}0, [r13]
    {instruction} {destination}, {register}0
    {move} [r14], {destination}
    stmxcsr [r14+32]
    add r13, 36
    add r14, 36
    dec r12d
    jnz next
    mov eax, 1
    mov edi, 1
    lea rsi, [rip+outputs]
    mov edx, {len(records) * 36}
    syscall
    xor edi, edi
    mov eax, 60
    syscall
.org 0x1000
inputs:
"""
    references = []
    for values, csr in records:
        packed = struct.pack("<8fI", *values, csr)
        body += ".long " + ",".join(str(x) for x in struct.unpack("<9I", packed)) + "\n"
        references.append(expected(struct.unpack("<8f", packed[:32]), csr, width, "cvtt" in instruction))
    body += f"outputs: .zero {len(records) * 36}\n"
    name = f"{instruction}-{width}-{'same' if alias else 'different'}"
    return elf(directory, name, body, []), references


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", nargs="?", type=Path, default=Path("build/box64"))
    parser.add_argument("--engine", choices=("both", "interpreter", "dynarec"), default="both")
    parser.add_argument("--nohostext", default="", help="host extensions to disable, e.g. frintts")
    args = parser.parse_args()
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    environment = {k: v for k, v in os.environ.items() if not k.startswith("BOX64_")}
    environment.update(BOX64_NORCFILES="1", BOX64_LOG="0", BOX64_NOBANNER="1",
                       BOX64_DYNACACHE="0", BOX64_AVX="2", BOX64_DYNAREC_FASTROUND="0")
    environment["BOX64_DYNAREC_NOHOSTEXT"] = args.nohostext
    engines = (0, 1) if args.engine == "both" else (int(args.engine == "dynarec"),)
    failed, checked = [], 0
    with tempfile.TemporaryDirectory(prefix="box64-conversion-flags-") as tmp:
        for instruction, width in (("cvtps2dq", 16), ("cvttps2dq", 16),
                                   ("vcvtps2dq", 16), ("vcvttps2dq", 16),
                                   ("vcvtps2dq", 32), ("vcvttps2dq", 32)):
            for alias in (False, True):
                guest, references = fixture(Path(tmp), instruction, width, alias)
                for engine in engines:
                    environment["BOX64_DYNAREC"] = str(engine)
                    run = subprocess.run([str(args.binary.resolve()), str(guest)], env=environment,
                                         capture_output=True, timeout=15)
                    if run.returncode or len(run.stdout) != len(references) * 36:
                        raise RuntimeError(f"{guest.name}, JIT={engine}: exit={run.returncode}, "
                                           f"bytes={len(run.stdout)} {run.stderr.decode(errors='replace')}")
                    for index, (values, csr) in enumerate(references):
                        actual = run.stdout[index * 36:(index + 1) * 36]
                        actual_csr = struct.unpack_from("<I", actual, 32)[0]
                        checked += 1
                        if actual[:width] != values or actual_csr != csr:
                            failed.append(f"{guest.name}, JIT={engine}, case={index}: "
                                          f"MXCSR={actual_csr:#x}, expected={csr:#x}, "
                                          f"values_match={actual[:width] == values}")
    for error in failed[:20]:
        print(error)
    print(f"Packed conversion checks: {checked}, failures: {len(failed)}")
    raise SystemExit(bool(failed))


if __name__ == "__main__":
    main()
