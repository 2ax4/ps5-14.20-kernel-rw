# PS5 14.20 kernel offsets — live-verified table

**Status:** confirmed by one live 14.20 dump in this repo (2026-12-22, retail **PS5 Slim disc**,
`fw=0x14200007`). The dump was taken with the public 14.20 chain bundle
(Unkown607 / PR #415) and `payloads/kdump/kdump.elf` in the `elfldr.elf` slot. See
[`docs/verification.log`](docs/verification.log) for the beacon lines and
[`docs/dump-notes.md`](docs/dump-notes.md) for the run record.

Scope: one console. `prison0` is **not** proven by this dump. Later boots the same day ran
`payloads/krw/krw.elf`: `status` matched the table (run slide `0x14d30000`,
`secflags=0x0100000000000017`, `allproc` val `0xffffbc3d51b00000`, `rootvnode` val
`0xffffbc3d025214a0`, `mask=0xff`, same build string), `selftest=PASS`, and `proc 80` /
`cred 80` returned the live WebProcess `proc` / `ucred` (`proc` = `allproc` head, `pid` at
`proc+0xBC`, `ucred` at `proc+0x40`, list `next` at `proc+0x00`). The `PROC` / `CRED` struct
offsets are therefore exercised on 14.20.

## Live dump record

| Item | Value |
|---|---|
| Build string (`text + 0x1ab4380`) | `r230367/releases/14.20 Oct 14 2026 02:17:47` |
| Firmware version (`kernel_get_fw_version`) | `0x14200007` |
| Run slide | `0x171e0000` |
| `kdata_base_addr` | `0xffffffff980d0000` |
| Runtime `.text` | `0xffffffff973f0000` |
| Runtime `.rodata` | `0xffffffff980d0000` |
| Runtime `.data` | `0xffffffff98e75000` |
| Runtime `.bss` | `0xffffffff9a151c28` .. `0xffffffff9b252040` |
| Streamed | 51,912,768 bytes in 3 sections, 0 failed chunks |

| Section | Link base | Bytes | SHA-256 (this run) |
|---|---|---|---|
| `.rodata` | `0xffffffff80ef0000` | 14,307,328 (`0xda5000`) | `d877ee0701c62c3d25b68ae07c9dc19f26de6d10e75a0e6e0568ec6e94b90e35` |
| `.data` | `0xffffffff81c95000` | 19,778,600 (`0x12dcc28`) | `357de1c7123dc98abfb9df81b71857652313a3e1ccfd9f29bb6b90ae4694e740` |
| `.bss` | `0xffffffff82f71c28` | 17,826,840 (`0x1100418`) | `3462a0c64d7f37d4ee73d5ae45bb7cc53f93c9f88ecc8fc9ceda48b33a25ac52` |

The raw dump is not published.

## Image segment layout

| Segment | Link base | Size | Notes |
|---|---|---|---|
| `.text` (R-X) | `0xffffffff80210000` | `0x0ce0000` | execute-only at runtime (XOM); not dumped |
| `.rodata` (R--) | `0xffffffff80ef0000` | `0x0da5000` | dumped (`rodata.bin`) |
| `.data` (RW-) | `0xffffffff81c95000` | filesz `0x12dcc28`, memsz `0x23dd040` | dumped (`data.bin` + `bss.bin`); BSS ends `0xffffffff84072040` |

Runtime address = link base + slide. The chain sets `payload_args.kdata_base_addr = 0xffffffff80ef0000 + slide` (the rodata base; "kdata" in the SDK offset table).

## Symbols (unslid link-time VAs; add the per-boot slide)

Text-relative offsets are measured from `0xffffffff80210000`.

| Symbol | Link-time VA | Text-relative | Value in 14.20 dump | Status |
|---|---|---|---|---|
| `security_flags` | `0xffffffff81c94064` | `0x1a84064` | `0x0100000000000017` after chain GPU write (pre-write readback `0x100000000000003`) | confirmed |
| `target_id` | `0xffffffff81c9406d` | `0x1a8406d` | pre-write `0x3019008702` (chain readback) | field address confirmed |
| `qa_flags` | `0xffffffff81c94088` | `0x1a84088` | `0x0000000000010300` | confirmed |
| utoken field | `0xffffffff81c940ec` | `0x1a840ec` | `0x0000000100000000` (`security_flags + 0x88`) | confirmed |
| SDK `utoken_flags` | `0xffffffff81c940f0` | `0x1a840f0` | `0x0000000000000001` | overlap; see note |
| native `sysent[]` | `0xffffffff810aa950` | `0x0e9a950` | 732 valid rows (`0..731`), `0x30` stride, handler at `+0x08`, nargs at `+0x00` | confirmed |
| compat `sysent[]` | `0xffffffff810a20c0` | `0x0e920c0` | 674 valid rows (`0..673`), `0x30` stride | confirmed |
| build string | `0xffffffff81cc4380` | `0x1ab4380` | `r230367/releases/14.20 Oct 14 2026 02:17:47` | confirmed |
| `prison0` | `0xffffffff82e36fe0` | `0x2c26fe0` | first qword `0x0` | unproven; not a pointer |
| `pidhash_mask` | `0xffffffff837c9e30` | `0x35b9e30` | `0xff` | confirmed |
| `pidhashtbl` | `0xffffffff837c9e38` | `0x35b9e38` | `0xfffffbe301764000` | confirmed |
| `allproc_lock` | `0xffffffff837c9e80` | `0x35b9e80` | `0xffffffff986e9946` | address confirmed |
| `allproc` | `0xffffffff837c9ea0` | `0x35b9ea0` | `0xfffffbe73a82ccf0` | confirmed |
| `rootvnode` | `0xffffffff8404b510` | `0x3e3b510` | `0xfffffbe301d061c0` | confirmed |

Notes:

* **utoken offset.** The 14.20 chain reads and writes the 8-byte utoken value at
  `security_flags + 0x88` (`0xffffffff81c940ec`); the dump holds `0x100000000` there.
  The SDK v0.50 table lists `utoken_flags` at `security_flags + 0x8C` (`0xffffffff81c940f0`);
  that qword reads `0x1` because it is the high half of the same 8-byte value.
* **sysent counts.** SDK v0.50 lists 735 native / 677 compat entries (carried from 14.22/14.23).
  In the 14.20 dump the native table has 732 valid rows and the compat table has 674; the rows
  after that are not sysent structs (nargs is not a small integer, handler leaves `.text`).
* **`prison0`.** The candidate address holds `0x0` in the first qword, which fits a `struct prison`
  (not a pointer). This dump does not prove the address. None of the payloads in this repo read it.

## Struct offsets (14.22 static analysis, verified on 14.20 at runtime)

The dump does not contain live heap objects, so these were exercised at runtime instead: the
14.20 chain probes and the `krw` `PROC` / `CRED` helpers (`proc 80` / `cred 80`) read them from a
live WebProcess. Direct `r64` reads confirmed `proc+0x00` (`next`), `proc+0xBC` (pid) and
`proc+0x40` (`ucred`); the `ucred` fields below returned sane `uid`, `prison`, `authid`
(`0x4800000000000007`), `caps` and `attrs`.

| Struct | Offset | Field |
|---|---|---|
| `proc` | `+0x00` | `p_list` next (`allproc` list; confirmed by `krw` walk + `r64`) |
| `proc` | `+0x40` | `p_ucred` |
| `proc` | `+0x48` | `p_fd` |
| `proc` | `+0xB8` | `p_state` |
| `proc` | `+0xBC` | `p_pid` |
| `proc` | `+0xC0` | `p_hash_next` (pidhash chain; the `allproc` walk uses `+0x00` instead) |
| `ucred` | `+0x04` | `cr_uid` |
| `ucred` | `+0x08` | `cr_ruid` |
| `ucred` | `+0x0C` | `cr_svuid` |
| `ucred` | `+0x30` | `cr_prison` |
| `ucred` | `+0x58` | `sceAuthId` |
| `ucred` | `+0x60` / `+0x68` | `sceCaps[0]` / `sceCaps[1]` |
| `ucred` | `+0x80` | `sceAttr` |
| `filedesc` | `+0x08` / `+0x10` | `fd_cdir` / `fd_rdir` |

## Checks (run with `tools/verify_1420_dump.py kdump-out --kdata 0xffffffff980d0000`)

1. Segment sizes match the expected layout: PASS.
2. Build string reads cleanly and contains `releases/14.20`: PASS.
3. `security_flags` low dword `0x17`, qword `0x0100000000000017`: PASS.
4. `qa_flags` `0x10300`, utoken `0x100000000` (at `rodata + 0xda40ec`): PASS.
5. Native `sysent` 732/732 and compat `sysent` 674/674 handlers in kernel text with sane nargs: PASS.
6. BSS globals: `allproc`, `rootvnode`, `pidhashtbl` are nonzero kernel heap pointers; `pidhash_mask` is small: PASS.
7. Not done: byte diff against a 14.23 image (no 14.23 dump in this repo).
