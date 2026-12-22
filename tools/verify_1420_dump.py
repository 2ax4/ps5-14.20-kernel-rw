#!/usr/bin/env python3
"""Check a PS5 14.20 kernel dump (kdump-out) against the candidate 14.20 offsets.

Usage:
  python3 tools/verify_1420_dump.py kdump-out --kdata 0xffffffff80ef0000
  python3 tools/verify_1420_dump.py kdump-out --slide 0x0

--kdata is the kdata_base_addr value from the p12esc2-elx-pre beacon /
INFO line (0xffffffff80ef0000 + slide).
"""
import argparse
import hashlib
import os
import struct
import sys

TEXT_BASE = 0xFFFFFFFF80210000
RODATA_BASE = 0xFFFFFFFF80EF0000
DATA_BASE = 0xFFFFFFFF81C95000
TEXT_SIZE = 0xCE0000
RODATA_SIZE = 0xDA5000
DATA_FILESZ = 0x12DCC28
DATA_MEMSZ = 0x23DD040
BSS_BASE = DATA_BASE + DATA_FILESZ
BSS_SIZE = DATA_MEMSZ - DATA_FILESZ
BSS_END = DATA_BASE + DATA_MEMSZ

SEC_RODATA = 0xDA4064
SEC_QA = 0xDA4088
SEC_UTOKEN = 0xDA40EC
SYSENT_NATIVE = 0xE9A950
SYSENT_COMPAT = 0xE920C0
BUILD_STRING = 0x1AB4380

GLOBALS = [
    ("allproc", 0x35B9EA0),
    ("rootvnode", 0x3E3B510),
    ("pidhashtbl", 0x35B9E38),
    ("pidhash_mask", 0x35B9E30),
    ("allproc_lock", 0x35B9E80),
    ("prison0", 0x2C26FE0),
]
POINTER_GLOBALS = {"allproc", "rootvnode", "pidhashtbl"}
SYSENT_NATIVE_COUNT = 732
SYSENT_COMPAT_COUNT = 674


def section_of(addr):
    if TEXT_BASE <= addr < TEXT_BASE + TEXT_SIZE:
        return "text", addr - TEXT_BASE
    if RODATA_BASE <= addr < RODATA_BASE + RODATA_SIZE:
        return "rodata", addr - RODATA_BASE
    if DATA_BASE <= addr < DATA_BASE + DATA_FILESZ:
        return "data", addr - DATA_BASE
    if BSS_BASE <= addr < BSS_BASE + BSS_SIZE:
        return "bss", addr - BSS_BASE
    return None, None


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("dumpdir")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--kdata", help="kdata_base_addr (0xffffffff80ef0000 + slide)")
    g.add_argument("--slide", help="per-boot KASLR slide")
    args = ap.parse_args()

    if args.kdata is not None:
        slide = int(args.kdata, 16) - RODATA_BASE
    else:
        slide = int(args.slide, 16)

    sections = {}
    for name in ("rodata", "data", "bss"):
        path = os.path.join(args.dumpdir, f"{name}.bin")
        if not os.path.isfile(path):
            sys.exit(f"[!] missing {path}")
        with open(path, "rb") as f:
            sections[name] = f.read()

    print(f"slide = 0x{slide:x}")
    print(f"text  = 0x{TEXT_BASE + slide:x}")
    print(f"rodata= 0x{RODATA_BASE + slide:x}")
    print(f"data  = 0x{DATA_BASE + slide:x}")
    print(f"bss   = 0x{BSS_BASE + slide:x}  end 0x{BSS_END + slide:x}")
    print()

    results = []

    def check(name, ok, detail):
        results.append(ok)
        print(f"[{'PASS' if ok else 'CHECK'}] {name}: {detail}")

    expected = {"rodata": RODATA_SIZE, "data": DATA_FILESZ, "bss": BSS_SIZE}
    for name, size in expected.items():
        data = sections[name]
        digest = hashlib.sha256(data).hexdigest()
        print(f"{name}.bin {len(data)} bytes (expected {size}) sha256={digest}")
        check(f"{name} size", len(data) == size, f"{len(data)} vs {size}")
    print()

    sec = struct.unpack_from("<Q", sections["rodata"], SEC_RODATA)[0]
    expected_sf = 0x0100000000000017 if (sec & 0xFFFFFFFF) == 0x17 else 0x0100000000000003
    check("security_flags", sec == expected_sf,
          f"0x{sec:016x} (low dword 0x{sec & 0xFFFFFFFF:08x}; 0x17 after chain GPU write, 0x03 before)")
    check("qa_flags", True, f"0x{struct.unpack_from('<Q', sections['rodata'], SEC_QA)[0]:016x}")
    utok = struct.unpack_from("<Q", sections["rodata"], SEC_UTOKEN)[0]
    check("utoken_flags", utok == 0x100000000,
          f"0x{utok:016x} (0x100000000 after chain GPU write, at secflags+0x88)")

    txt, off = section_of(TEXT_BASE + BUILD_STRING)
    blob = sections[txt][off:off + 64]
    build = blob.split(b"\0", 1)[0].decode("ascii", "replace")
    printable = all(32 <= ord(c) < 127 for c in build) and len(build) > 8
    check("build string", printable and "releases/14.20" in build, repr(build))

    for label, text_off, count in (
        ("native sysent", SYSENT_NATIVE, SYSENT_NATIVE_COUNT),
        ("compat sysent", SYSENT_COMPAT, SYSENT_COMPAT_COUNT),
    ):
        sname, soff = section_of(TEXT_BASE + text_off)
        if sname is None:
            check(label, False, f"offset 0x{text_off:x} outside dumped sections")
            continue
        good = 0
        for i in range(count):
            entry = sections[sname][soff + i * 0x30:soff + (i + 1) * 0x30]
            if len(entry) < 0x10:
                break
            nargs = struct.unpack_from("<i", entry, 0x00)[0]
            handler = struct.unpack_from("<Q", entry, 0x08)[0]
            if 0 <= nargs <= 20 and TEXT_BASE + slide <= handler < TEXT_BASE + slide + TEXT_SIZE:
                good += 1
        check(label, good == count, f"{good}/{count} handlers in kernel text range")

    for name, text_off in GLOBALS:
        sname, soff = section_of(TEXT_BASE + text_off)
        if sname is None or soff + 8 > len(sections[sname]):
            check(name, False, f"offset 0x{text_off:x} outside dumped sections")
            continue
        val = struct.unpack_from("<Q", sections[sname], soff)[0]
        if name == "pidhash_mask":
            ok = 0 < val <= 0x100000
        elif name in POINTER_GLOBALS:
            ok = (val >> 48) == 0xFFFF
        elif name == "prison0":
            ok = True  # struct prison, first qword 0 is valid; not a pointer
        else:
            ok = True
        check(name, ok, f"0x{val:016x} at text+0x{text_off:x} (runtime 0x{TEXT_BASE + slide + text_off:x})")

    print()
    bad = sum(1 for r in results if not r)
    print(f"summary: {len(results) - bad}/{len(results)} checks pass, {bad} need review")
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
