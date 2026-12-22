# 14.20 kernel dump — notes

**Status: run once in this repo (2026-12-22).** Shell: retail **PS5 Slim (disc)**, firmware
14.20 (`fw=0x14200007`). The raw dump (`rodata.bin`, `data.bin`, `bss.bin`) is **not** published:
live `.bss` holds kernel log strings with account identifiers, and the image contents are Sony
code/data. Only derived offsets, hashes and tooling are published.

## Run

1. Served the 14.20 chain bundle (`host.py`) after stopping the local Pi-hole container (it held UDP/TCP 53).
2. Backed up the bundle's `elfldr.elf` (394,480 bytes), then copied `payloads/kdump/kdump.elf` there as `elfldr.elf`.
3. Receiver first: `python3 tools/wait_recv.py <PS5_IP> --out kdump-out`
4. Cold booted the PS5, set DNS primary to the PC IP / secondary `0.0.0.0`, opened User's Guide.
5. Connected after ~123 s (`p12esc2-elx-pre`); dump finished in ~30 s.
6. Verified: `python3 tools/verify_1420_dump.py kdump-out --kdata 0xffffffff980d0000`

## Record

```
Build: r230367/releases/14.20 Oct 14 2026 02:17:47
Firmware version: 0x14200007
Console model: PS5 Slim (disc)
Run slide: 0x171e0000
kdata_base_addr: 0xffffffff980d0000
```

| Section | Link-time VA | Runtime VA | Bytes | SHA-256 (this run) |
|---|---|---|---|---|
| `.rodata` | `0xffffffff80ef0000` | `0xffffffff980d0000` | 14,307,328 (`0xda5000`) | `d877ee0701c62c3d25b68ae07c9dc19f26de6d10e75a0e6e0568ec6e94b90e35` |
| `.data` (file-backed RW) | `0xffffffff81c95000` | `0xffffffff98e75000` | 19,778,600 (`0x12dcc28`) | `357de1c7123dc98abfb9df81b71857652313a3e1ccfd9f29bb6b90ae4694e740` |
| `.bss` (live) | `0xffffffff82f71c28` | `0xffffffff9a151c28` | 17,826,840 (`0x1100418`) | `3462a0c64d7f37d4ee73d5ae45bb7cc53f93c9f88ecc8fc9ceda48b33a25ac52` |

Total streamed: **51,912,768 bytes**, **0 failed chunks**. BSS end: `0xffffffff84072040` (runtime `0xffffffff9b252040`).

## Validation performed

- [x] Segment layout matches the expected 14.22/14.23 layout (sizes above).
- [x] Build string at `text + 0x1ab4380` reads `r230367/releases/14.20 Oct 14 2026 02:17:47`.
- [x] Security flags page (`rodata + 0xda4064`): qword `0x0100000000000017` (`17 00 00 00 00 00 00 01`) after the chain.
- [x] QA flags (`rodata + 0xda4088`) = `0x10300`; utoken (`rodata + 0xda40ec`, `security_flags + 0x88`) = `0x100000000`.
- [x] Native sysent at `rodata + 0x1ba950`: 732 valid rows, all handlers inside kernel text + slide, sane nargs.
- [x] Compat sysent at `rodata + 0x1ba0c0`: 674 valid rows.
- [x] Globals in BSS: `allproc` `0xfffffbe73a82ccf0`, `rootvnode` `0xfffffbe301d061c0`, `pidhashtbl` `0xfffffbe301764000`, `pidhash_mask` `0xff`.
- [ ] Byte diff vs a 14.23 image: not done (no 14.23 dump available in this repo).
- [ ] `prison0` candidate (`0xffffffff82e36fe0`) holds `0x0` in its first qword; offset not proven.

## Not dumped: `.text`

Kernel `.text` is mapped execute-only (XOM / NPT), and the kernel has a copyout guard for
kernel-text reads. A data read of `.text` can fault and panic the console, so it is skipped
(`text_dump=0` in the payload). The dump is `.rodata` + `.data` + `.bss` only.
