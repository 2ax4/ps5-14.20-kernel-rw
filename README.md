# PS5 14.20 — kernel offsets, dump notes & R/W payload tooling

**Offset status:** confirmed on a live 14.20 console in this repo (2026-12-22, retail **PS5 Slim
disc**, `fw=0x14200007`; see [`OFFSETS-14.20.md`](OFFSETS-14.20.md) and
[`docs/verification.log`](docs/verification.log)). The dump confirmed the segment layout, the
build string (`r230367/releases/14.20 Oct 14 2026 02:17:47`), `security_flags`
(`0x0100000000000017` after the chain GPU write), `qa_flags` (`0x10300`), the utoken field
(`0x100000000` at `security_flags + 0x88`), the `sysent` tables (732 native / 674 compat rows)
and the BSS globals (`allproc`, `rootvnode`, `pidhashtbl`, `pidhash_mask`). `krw.elf` ran on the
same console and day: `status` OK, `selftest=PASS` (read + no-op write to `allproc`), and
`proc 80` / `cred 80` returned live WebProcess `proc` / `ucred` data (walk from `allproc` via
`proc+0x00`, pid at `proc+0xBC`, ucred at `proc+0x40`). `prison0` is still unproven.

This repo holds the 14.20-specific pieces derived from the public 14.20 chain:

* **14.20 kernel offsets** (`OFFSETS-14.20.md`) — segment layout, `security_flags`, `allproc`,
  `rootvnode`, `pidhashtbl`, `sysent`, struct offsets, and the dump values that confirm them.
* **`kdump.elf`** — SDK payload that streams kernel `.rodata`, `.data` and `.bss` to a host over
  TCP 9999.
* **`krw.elf` + `tools/krw.py`** — SDK payload that exposes kernel read/write, process/ucred
  helpers and a `status` / `selftest` check over TCP 9998.
* Dump run notes (`docs/dump-notes.md`) and sanitized verification log (`docs/verification.log`).

> **No raw kernel dump is included.** The live dump contains kernel log strings with account
> identifiers and Sony kernel image bytes; publish only derived offsets, hashes and tooling.

## The 14.20 chain

The 14.20 userland → kernel chain is **not** in this repo. Public 14.20 chain options:

* [`Unkown607/PS5-14.20-WebKit-Chain`](https://github.com/Unkown607/PS5-14.20-WebKit-Chain) —
  self-contained 14.20 bundle (PC host `host.py`, DNS + HTTPS for User's Guide).
* [`ZigZagBoi1/V14.00-v14.23-Research`](https://github.com/ZigZagBoi1/V14.00-v14.23-Research)
  `payloads/14.20-full/` — same bundle, merged via PR #415.
* [`BreadJS/elnino`](https://github.com/BreadJS/elnino) — browser-based page for 14.22/14.23;
  its README lists 14.20 as WIP and its `src/firmware/offsets/14.20.js` exists. Not used by the
  steps below.

Verified on one retail **PS5 Pro, firmware 14.20** (PR #415 / PR #397). This repo's own run
(2026-12-22, PS5 **Slim** disc, firmware 14.20) shows the same bundle plus `kdump.elf` in the
`elfldr.elf` slot works there too. The chain does:

1. fontRanges UAF → native ROP/SROP → GPU stale-PTE fd-table reclaim → fake-pipe kernel R/W;
2. `ucred` root, KASLR slide, PTE walk;
3. GPU DMA physical write to the `LOAD2` `security_flags` page (temporary ★Debug Settings);
4. `allproc` walk + SceShellUI `filedesc` root swap → sandbox escape → `jitshm` shellcode;
5. fetches `/elfldr.elf` from its own HTTPS host, maps it into a jitshm RWX region, and calls
   its entry with crafted `payload_args` (`rwpair`, `rwpipe`, `kpipe_addr`,
   `kdata_base_addr = 0xffffffff80ef0000 + slide`, and a libkernel syscall stub).

The SDK crt uses `payload_args` for `kernel_copyout` / `kernel_copyin` (arbitrary kernel R/W via
the pipe buffer):

* `kdump.elf` reads `.rodata` + `.data` + `.bss` in 64 KB `kernel_copyout` chunks, TCP `9999`.
* `krw.elf` serves a line protocol on TCP `9998` (`R`, `W`, `R64`, `W64`, `PROC`, `CRED`, `STR`,
  `STATUS`, `SELFTEST`).

SDK v0.50 `crt/kernel.c` already contains the 14.20 branch (`case 0x14200000`), so the payload
ELFs need **no firmware byte patch** (unlike 14.23, which needed the 3-byte `0x14220000` →
`0x14230000` selector change).

## Running a payload

1. **Start the host client first** — the payload listens, accepts one client, and the WebProcess
   can be OOM-killed by the console shortly after a run, so connect immediately:
   * dump: `python3 tools/wait_recv.py <PS5_IP> --out kdump-out` (polls TCP 9999 every 100 ms)
   * KRW: `python3 tools/krw.py <PS5_IP> --wait 900 shell` (polls TCP 9998); optional
     `python3 tools/bridge.py --ps5 <PS5_IP>` holds the session behind a local proxy.
2. **Serve the payload in place of the chain bundle's `elfldr.elf`** (keep a backup of the
   original). `krw.elf` and `kdump.elf` are the same size and fit the chain's image-copy window.
3. **Run the 14.20 chain** from the bundle:
   ```sh
   sudo python3 host.py
   ```
   Set the PS5 **Settings → Network → … → Advanced Settings → DNS Settings**: Primary DNS = PC
   LAN IP, Secondary = `0.0.0.0`. Cold boot the PS5 and open **Settings → User's Guide** as the
   first browser page; accept the self-signed certificate. Watch the `p12fd-*` / `p12esc2-*`
   beacons on the host.
4. When the chain reaches `p12esc2-elx-pre`, the payload runs and your waiting client connects.

> Swapping `elfldr.elf` for `kdump.elf` / `krw.elf` is the same method used on 14.23. It works
> on a PS5 Slim with 14.20 for both `kdump.elf` (this repo's 2026-12-22 run: 51,912,768 bytes,
> 0 failed chunks) and `krw.elf` (`status` OK, `selftest=PASS`). If the chain expects the original
> `elfldr.elf` (394,480 bytes), restore the backup and retry.

## Repository layout

```
OFFSETS-14.20.md              confirmed symbols / struct offsets / layout + dump hashes
docs/dump-notes.md            dump run record, sizes, hashes, validation results
docs/verification.log         sanitized on-console milestones (kdump run + PR #397 quote)
payloads/kdump/               ps5_kdump.c + build.sh
payloads/krw/                 ps5_krw.h, krw_payload.c + build.sh + README
tools/krw.py                  KRW client (interactive shell / one-shot commands)
tools/bridge.py               auto-connect + local proxy for the one-shot KRW session
tools/recv_kdump.py           dump receiver / saver
tools/wait_recv.py            auto-connect dump receiver
tools/verify_1420_dump.py     check a 14.20 dump against the confirmed offsets
```

## Building

Payloads are built with the official prebuilt **ps5-payload-sdk v0.50** (GPLv3+):

```shell
PS5_PAYLOAD_SDK=/path/to/ps5-payload-sdk ./payloads/krw/build.sh
PS5_PAYLOAD_SDK=/path/to/ps5-payload-sdk ./payloads/kdump/build.sh
```

Prebuilt hashes (rebuilt from this repo with SDK v0.50):

| File | Size | SHA-256 |
|---|---|---|
| `payloads/kdump/kdump.elf` | 99,656 | `2505e5b6ad6926bf44c92592004deb9d56f58d79735b1eb7abf71e95f62312f8` |
| `payloads/krw/krw.elf` | 99,656 | `fea17cf191ecb2a9dbcdcfc1c71f69989423bfbf87166216bf06b78da2bb86d6` |

14.20 dump sections (this repo's run; raw files not published):

| Section | Bytes | SHA-256 |
|---|---|---|
| `rodata.bin` | 14,307,328 | `d877ee0701c62c3d25b68ae07c9dc19f26de6d10e75a0e6e0568ec6e94b90e35` |
| `data.bin` | 19,778,600 | `357de1c7123dc98abfb9df81b71857652313a3e1ccfd9f29bb6b90ae4694e740` |
| `bss.bin` | 17,826,840 | `3462a0c64d7f37d4ee73d5ae45bb7cc53f93c9f88ecc8fc9ceda48b33a25ac52` |

## Limits and safety

* **Tethered.** Reboot clears all kernel patches and the Debug Settings unlock. Secure Boot
  prevents persistence.
* **Kernel `.text` is execute-only (XOM)** and is not readable via `kernel_copyout`; reading it
  can fault/panic. The dump covers `.rodata`, `.data` and live `.bss` only.
* **`W` / `kernel_copyin` targets ordinary RW kernel memory only.** The `LOAD2` flag page
  (`security_flags` / `qa_flags` at text + `0x1a84064` / `+0x1a84088`) is write-protected; the
  chain reaches it via GPU DMA. Direct CPU writes there fault/panic.
* **OOM window:** the WebProcess can be killed by the console shortly after the chain completes;
  connect to payload listeners immediately and do KRW work quickly. One client per payload run.
* **Read path** on 14.20 is proven in this repo (PS5 Slim: 51,912,768 bytes, 0 failed chunks).
  **`krw.elf` write path** is proven as far as `SELFTEST=PASS` on a PS5 Slim: an identical qword
  written back to `allproc` with `kernel_copyin`. The `PROC` / `CRED` helpers were verified on the
  same console with `proc 80` / `cred 80` (WebProcess pid 80, `allproc` walk). Other RW write
  addresses are not yet exercised.
* Public 14.20 chain evidence is one retail PS5 Pro; this repo's chain + `kdump` + `krw` runs are
  one PS5 Slim. Other consoles and models are untested.
* Experimental kernel research on hardware you own, on an isolated LAN. It can crash, wedge or
  drop the console into Safe Mode; back up saves and keep a recovery PUP. No piracy / DRM
  circumvention / targeting other consoles or services.

## Credits

* **14.20 chain:** [Unkown607](https://github.com/Unkown607) (PR #415 / PR #397),
  [ZigZagBoi1/V14.00-v14.23-Research](https://github.com/ZigZagBoi1/V14.00-v14.23-Research).
* **SDK / payload work:** [ps5-payload-dev/sdk](https://github.com/ps5-payload-dev/sdk) and
  [ps5-payload-dev/elfldr](https://github.com/ps5-payload-dev/elfldr) (v0.50, 14.20/14.22 offsets),
  [BreadJS](https://github.com/BreadJS) (ElNino 14.22/14.23 offset forks).
* **WebKit userland lineage:** Andrew-dll / galberik-userland, MotoSquid, mja00 and the other
  researchers credited in the chain PRs.
* **This repo's structure:** adapted from
  [Blitzedzz-3/ps5-14.23-kernel-rw](https://github.com/Blitzedzz-3/ps5-14.23-kernel-rw).

## License

GPL-3.0-or-later (see `LICENSE`). Payloads link the GPLv3+ ps5-payload-sdk crt; host tools and
docs are provided under the same license for simplicity.
