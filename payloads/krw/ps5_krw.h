/*
 * ps5_krw.h - minimal kernel read/write helpers for PS5 firmware 14.20
 *
 * Runs inside an SDK payload executed by the 14.20 chain (PR #415 style):
 * payload_args carries the overlapped IPv6 socket pair, the pipe fds and the
 * kernel pipe object address, so crt's kernel_copyout()/kernel_copyin()
 * provide a pipe-backed arbitrary kernel read/write primitive.
 *
 * Offset status: checked against a live 14.20 dump (retail PS5 Slim, 2026-12-22):
 * security_flags, target_id, qa_flags, utoken, sysent tables, build string and the
 * BSS globals below. The proc/ucred struct offsets were checked at runtime with the
 * krw PROC/CRED helpers on the same console. See OFFSETS-14.20.md for the values.
 */
#pragma once

#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>
#include <ps5/kernel.h>

/* 14.20 candidate link-time image segment bases (add slide at runtime) */
#define K1420_TEXT_BASE     0xffffffff80210000ULL   /* .text  R-X  size 0xce0000  */
#define K1420_RODATA_BASE   0xffffffff80ef0000ULL   /* .rodata R-  size 0xda5000  */
#define K1420_DATA_BASE     0xffffffff81c95000ULL   /* .data  RW-  filesz 0x12dcc28, memsz 0x23dd040, ends 0xffffffff84072040 */

/* text-relative offsets (runtime address = K1420_TEXT_BASE + slide + off) */
#define K1420_OFF_SECURITY_FLAGS  0x1a84064ULL   /* 0xffffffff81c94064, 14.20 readback: 0x17 after chain */
#define K1420_OFF_TARGETID        0x1a8406dULL
#define K1420_OFF_QA_FLAGS        0x1a84088ULL
#define K1420_OFF_UTOKEN_FLAGS    0x1a840ecULL   /* security_flags + 0x88; chain writes 0x100000000 here */
#define K1420_OFF_SYSENT_NATIVE   0x0e9a950ULL   /* 0xffffffff810aa950, 732 valid rows (dump), handler @ +0x08 */
#define K1420_OFF_SYSENT_COMPAT   0x0e920c0ULL   /* 0xffffffff810a20c0, 674 valid rows (dump) */
#define K1420_OFF_BUILD_STRING    0x1ab4380ULL   /* rw data + 0x2f380 */
#define K1420_OFF_PRISON0         0x2c26fe0ULL   /* 0xffffffff82e36fe0, not proven by dump, unused here */
#define K1420_OFF_PIDHASH_MASK    0x35b9e30ULL   /* 0xffffffff837c9e30 */
#define K1420_OFF_PIDHASHTBL      0x35b9e38ULL   /* 0xffffffff837c9e38 */
#define K1420_OFF_ALLPROC_LOCK    0x35b9e80ULL   /* 0xffffffff837c9e80 */
#define K1420_OFF_ALLPROC         0x35b9ea0ULL   /* 0xffffffff837c9ea0 */
#define K1420_OFF_ROOTVNODE       0x3e3b510ULL   /* 0xffffffff8404b510 */

/* struct offsets (14.22 static analysis, carried by the 14.20 chain probes) */
#define K1420_PROC_P_UCRED   0x40ULL
#define K1420_PROC_P_FD      0x48ULL
#define K1420_PROC_P_STATE   0xb8ULL
#define K1420_PROC_P_PID     0xbcULL
#define K1420_PROC_P_LISTNEXT 0x00ULL   /* allproc list next */
#define K1420_UCRED_UID      0x04ULL
#define K1420_UCRED_RUID     0x08ULL
#define K1420_UCRED_SVUID    0x0cULL
#define K1420_UCRED_PRISON   0x30ULL
#define K1420_UCRED_AUTHID   0x58ULL
#define K1420_UCRED_CAPS0    0x60ULL
#define K1420_UCRED_CAPS1    0x68ULL
#define K1420_UCRED_ATTRS    0x80ULL

static inline uint64_t krw_slide(void) {
  return (uint64_t)KERNEL_ADDRESS_TEXT_BASE - K1420_TEXT_BASE;
}
static inline uint64_t krw_sym(uint64_t text_rel_off) {
  return K1420_TEXT_BASE + krw_slide() + text_rel_off;
}

static inline int krw_read(uint64_t addr, void *buf, size_t len) {
  return kernel_copyout((unsigned long)addr, buf, (unsigned long)len);
}
static inline int krw_write(uint64_t addr, const void *buf, size_t len) {
  return kernel_copyin(buf, (unsigned long)addr, (unsigned long)len);
}
static inline uint64_t krw_read64(uint64_t addr) {
  uint64_t v = 0;
  krw_read(addr, &v, sizeof(v));
  return v;
}
static inline uint32_t krw_read32(uint64_t addr) {
  uint32_t v = 0;
  krw_read(addr, &v, sizeof(v));
  return v;
}
static inline int krw_write64(uint64_t addr, uint64_t val) {
  return krw_write(addr, &val, sizeof(val));
}

/* walk allproc list (next at proc+0x00, pid at proc+0xbc) */
static inline uint64_t krw_find_proc(uint32_t pid) {
  uint64_t proc = krw_read64(krw_sym(K1420_OFF_ALLPROC));
  for (int i = 0; proc && i < 8192; i++) {
    if ((proc >> 48) != 0xffffull) return 0;
    if (krw_read32(proc + K1420_PROC_P_PID) == pid) return proc;
    proc = krw_read64(proc + K1420_PROC_P_LISTNEXT);
  }
  return 0;
}
