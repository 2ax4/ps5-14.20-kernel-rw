# krw — PS5 14.20 kernel read/write payload

SDK payload server (`krw.elf`) + host client (`../../tools/krw.py`) that turns the working 14.20
chain's `payload_args` into an on-demand kernel read/write console.

| File | Purpose |
|---|---|
| `ps5_krw.h` | Reusable header: `krw_read`, `krw_write`, `krw_read64/32`, `krw_write64`, `krw_sym(off)`, `krw_find_proc(pid)`, 14.20 candidate symbol/struct offsets |
| `krw_payload.c` | Payload server source; listens on TCP `0.0.0.0:9998`, accepts one client |
| `krw.elf` | Prebuilt stripped payload; must fit the chain's image-copy window. SHA-256 below |
| `build.sh` | Rebuild with official ps5-payload-sdk v0.50 (no firmware patch needed for 14.20) |

## How it works

The 14.20 chain (PR #415 bundle) passes `payload_args` (`rwpipe`, `rwpair` = overlapped IPv6
sockets, `kpipe_addr`, and `kdata_base_addr = 0xffffffff80ef0000 + slide`) and a libkernel syscall
stub. The SDK crt uses these for `kernel_copyout` / `kernel_copyin`, i.e. arbitrary kernel
read/write through the targeted pipe buffer.

* **Read** (`R`): proven on 14.20 by this repo's `kdump.elf` run (51,912,768 bytes, 0 failed
  chunks) and by `krw.elf` `status` / `PROC` / `CRED` on a live console.
* **Write** (`W` / `W64`): SDK `kernel_copyin` (the chain's own `p12esc2-sdk-copyin` validated
  the same pipe-write mechanism). `SELFTEST` reads `allproc`, writes the identical qword back via
  `kernel_copyin`, re-reads and compares — a safe no-op write test; **PASS** on 14.20.
* **`PROC` / `CRED`**: walk `allproc` from its list head (`next` at `proc+0x00`), match pid at
  `proc+0xBC`, read `ucred` at `proc+0x40`; `ucred` fields from `+0x04` to `+0x80`. Verified on
  14.20 with WebProcess pid 80 (`uid=0`, `authid=0x4800000000000007`).
* **Do not write the LOAD2 flags page** (`security_flags` / `qa_flags` = text + `0x1a84064` /
  `+0x1a84088`): it is write-protected; direct CPU writes fault/panic. The chain writes it via
  GPU DMA. `W` is for ordinary RW kernel memory only.
* **Kernel `.text` is XOM** and may not be readable via `R`.

## Usage

Start the client **before** the chain run so it connects the instant the payload listens:
```shell
python3 ../../tools/krw.py <PS5_IP> --wait 900 shell
```
Then serve `krw.elf` in place of the chain bundle's `elfldr.elf`, restart the host with a fresh
process, cold-boot the PS5 and open User's Guide. When the chain reaches `p12esc2-elx-pre`,
`krw.py` connects and drops you at `krw>`. Start with `status`, `selftest`, `cred <pid>`.
Optional: `python3 ../../tools/bridge.py --ps5 <PS5_IP>` connects as soon as the listener opens
and re-exposes it on `127.0.0.1:9997` for repeated local `krw.py` sessions.

### One-shot examples
```shell
python3 tools/krw.py <PS5_IP> status
python3 tools/krw.py <PS5_IP> selftest
python3 tools/krw.py <PS5_IP> read 0xffffffff837c9ea0 32   # allproc (unslid; add slide from status)
python3 tools/krw.py <PS5_IP> read 0xffffffff81c94064 16   # security_flags page (read only)
python3 tools/krw.py <PS5_IP> write <addr> <hexbytes>      # RW kernel memory only
python3 tools/krw.py <PS5_IP> proc 79
python3 tools/krw.py <PS5_IP> cred 79
python3 tools/krw.py <PS5_IP> str <addr> 128
```
Addresses are **runtime addresses** (link-time + slide). `status` prints the current slide and
the symbols already slid.

### Protocol (TCP 9998, one client, line-based)
| Request | Response |
| `PING` | `PONG` |
| `STATUS` | `OK fw=0x… slide=0x… … build="r??????/releases/14.20 …"` |
| `SELFTEST` | `OK selftest=PASS …` / `FAIL` |
| `R <hexaddr> <len>` | `OK <hex>` (len ≤ `0x4000` ) |
| `W <hexaddr> <hexbytes>` | `OK <nbytes>` / `ERR write rc=…` (≤ `0x4000` ) |
| `R64 <addr>` / `W64 <addr> <val>` | `OK 0x…` / `OK` |
| `PROC <pid>` | `OK proc=0x… ucred=0x… fd=0x… state=…` |
| `CRED <pid>` | `OK uid=… ruid=… prison=0x… authid=0x… caps0=0x… caps1=0x…` |
| `STR <addr> <max>` | `OK "…"` |
| `QUIT` | `OK bye` (payload returns, `p12esc2-elx-ret` fires) |

### Limits
* One client, one session per chain run. A new session needs a new chain run + cold boot.
* The WebProcess may be OOM-killed shortly after the chain; stay connected and be quick.
* Tethered only; reboot clears everything.
