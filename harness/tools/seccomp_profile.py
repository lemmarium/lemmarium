#!/usr/bin/env python3
"""
Zero-Dependency Linux `x86_64` `seccomp-bpf` Syscall Allowlist Compiler (`SPEC-02 §2.2.1` / `lmr-seccomp-v1`).

Compiles a deterministic classic BPF (`struct sock_filter`) program loaded via `bwrap --seccomp <FD>`
for every sandboxed Lean 4.36.0 and external independent kernel subprocess (`nanoda_bin`, `con-ron`,
`con-leche`, `leanchecker-paranoid`, `leanchecker`) on the V1 certified Validator target
`x86_64-unknown-linux-gnu`.

Three-tier cross-LTS defense-in-depth policy (validated across active x86_64 Linux LTS glibc 2.34..2.42+):
  1. Architecture & ABI lock:
     - Reject any foreign `seccomp_data.arch` (e.g. 32-bit `i386` compat) -> `SECCOMP_RET_KILL_PROCESS`
     - Reject x32 ABI (`nr >= 0x40000000`) -> `SECCOMP_RET_KILL_PROCESS`
  2. Register-validated `clone` + `ioctl` + minimal verified allowlist:
     - `clone`: require `hi32(flags) == 0`, forbid all `CLONE_NEW* | CLONE_PTRACE | CLONE_UNTRACED | CLONE_PIDFD`,
       and require `CLONE_THREAD` (allows runtime pthreads while blocking `fork()` and nested namespaces!)
     - `ioctl`: return `ENOTTY` (closes entire kernel ioctl driver surface while glibc `isatty()` degrades cleanly)
     - Verified minimal syscall allowlist (`ALLOW_SYSCALL_NAMES`) -> `SECCOMP_RET_ALLOW`
  3. Explicit high-risk blocklist + safe `ENOSYS` fallback:
     - Networking (`socket*`, `connect`, `bind`, `sendto`, ...), kernel/debug primitives (`ptrace`, `bpf`,
       `userfaultfd`, `perf_event_open`, `keyctl`, `process_vm_*`, `pidfd_*`, `memfd_create`),
       namespace/mount/host mutation (`unshare`, `setns`, `mount*`, `chroot`, `pivot_root`, `*_module`,
       `kexec_*`, `reboot`, ...), and process creation (`fork`, `vfork`, `execveat`) -> `SECCOMP_RET_ERRNO(EPERM)`
     - All remaining / future syscalls (notably `io_uring_*`, `clone3`, `prctl`, `openat2`, `mseal`, and
       future glibc variants) -> `SECCOMP_RET_ERRNO(ENOSYS)` so `libuv` degrades cleanly from `io_uring`
       to `epoll` and glibc degrades cleanly from `clone3` to register-validated `clone` across Ubuntu
       22.04–26.04, Debian 12–13, and RHEL/Rocky 9–10 without consensus-splitting `SIGSYS` crashes.

Fail-closed rule: any non-`x86_64` architecture (including `aarch64`) raises `SeccompUnsupportedArchError` —
NEVER silently disable seccomp.
"""
from __future__ import annotations

import contextlib
import errno
import functools
import os
import platform
import struct
from typing import Iterator

SECCOMP_PROFILE_VERSION = "lmr-seccomp-v1"

# Linux `AUDIT_ARCH_X86_64` (`<linux/audit.h>`)
AUDIT_ARCH_X86_64 = 0xC000003E

# Linux `seccomp` return actions (`<linux/seccomp.h>`)
SECCOMP_RET_KILL_PROCESS = 0x80000000
SECCOMP_RET_ERRNO = 0x00050000
SECCOMP_RET_ALLOW = 0x7FFF0000

# Linux `struct seccomp_data` byte offsets (little-endian x86_64)
_OFF_NR = 0
_OFF_ARCH = 4
_OFF_ARG0_LO = 16
_OFF_ARG0_HI = 20

# Classic BPF opcodes (`<linux/bpf_common.h>`)
_BPF_LD = 0x00
_BPF_W = 0x00
_BPF_ABS = 0x20
_BPF_JMP = 0x05
_BPF_JEQ = 0x10
_BPF_JGE = 0x30
_BPF_JSET = 0x40
_BPF_K = 0x00
_BPF_RET = 0x06

_BPF_MAXINSNS = 4096
_X32_SYSCALL_BIT = 0x40000000

# Linux `clone` flags (`<linux/sched.h>`)
CLONE_NEWTIME = 0x00000080
CLONE_PIDFD = 0x00001000
CLONE_PTRACE = 0x00002000
CLONE_THREAD = 0x00010000
CLONE_NEWNS = 0x00020000
CLONE_UNTRACED = 0x00800000
CLONE_NEWCGROUP = 0x02000000
CLONE_NEWUTS = 0x04000000
CLONE_NEWIPC = 0x08000000
CLONE_NEWUSER = 0x10000000
CLONE_NEWPID = 0x20000000
CLONE_NEWNET = 0x40000000

CLONE_FORBIDDEN_FLAGS = (
    CLONE_NEWTIME
    | CLONE_PIDFD
    | CLONE_PTRACE
    | CLONE_NEWNS
    | CLONE_UNTRACED
    | CLONE_NEWCGROUP
    | CLONE_NEWUTS
    | CLONE_NEWIPC
    | CLONE_NEWUSER
    | CLONE_NEWPID
    | CLONE_NEWNET
)


class SeccompUnsupportedArchError(RuntimeError):
    """Raised fail-closed when the host architecture is not certified `x86_64`."""


# Verified minimal allowlist across Lean 4.36.0 + all 5 independent external kernels + bwrap PID-1 init.
# Explicitly excludes: chmod*, chown*, symlink*, link*, mknod*, ioctl, prctl, clone3, io_uring_*,
# fork, vfork, execveat, socket*, ptrace, bpf, userfaultfd, mount*, unshare, setns, keyctl, memfd_create.
ALLOW_SYSCALL_NAMES: tuple[str, ...] = (
    # File / FS (strictly bounded by bwrap read-only mounts + isolated /work, /out, /tmp)
    "read", "write", "pread64", "pwrite64", "readv", "writev",
    "open", "openat", "close", "close_range",
    "stat", "fstat", "lstat", "newfstatat", "statx",
    "lseek", "access", "faccessat", "faccessat2",
    "readlink", "readlinkat", "getcwd", "chdir", "fchdir",
    "getdents", "getdents64", "fcntl", "dup", "dup2", "dup3",
    "rename", "renameat", "renameat2", "unlink", "unlinkat",
    "mkdir", "mkdirat", "rmdir", "ftruncate", "truncate", "fsync", "fdatasync",
    "umask", "utimensat", "statfs", "fstatfs",
    # Memory management
    "brk", "mmap", "munmap", "mprotect", "mremap", "madvise",
    # Process / thread / signal / sync (`execve` required once by bwrap; `wait4`/`waitid` by bwrap PID-1)
    "execve", "exit", "exit_group", "wait4", "waitid",
    "arch_prctl", "set_tid_address", "set_robust_list", "get_robust_list",
    "rseq", "futex", "sched_yield", "sched_getaffinity", "getcpu",
    "getpid", "gettid", "getppid", "getuid", "geteuid", "getgid", "getegid",
    "rt_sigaction", "rt_sigprocmask", "rt_sigreturn", "sigaltstack", "tgkill", "tkill",
    "prlimit64", "getrlimit", "getrusage", "sysinfo", "uname",
    # Event / pipe (Lean libuv epoll fallback + Rust stdlib)
    "pipe", "pipe2", "eventfd", "eventfd2",
    "epoll_create", "epoll_create1", "epoll_ctl", "epoll_wait", "epoll_pwait",
    "poll", "ppoll", "select", "pselect6",
    # Time / entropy (glibc ASLR/malloc & monotonic timers)
    "clock_gettime", "clock_getres", "gettimeofday", "time", "nanosleep", "clock_nanosleep",
    "getrandom",
)

# Explicit high-risk syscalls denied deterministically with `EPERM` (never allowed even as fallback).
EPERM_SYSCALL_NAMES: tuple[str, ...] = (
    # All networking
    "socket", "connect", "accept", "accept4", "bind", "listen",
    "sendto", "recvfrom", "sendmsg", "recvmsg", "sendmmsg", "recvmmsg",
    "socketpair", "shutdown", "setsockopt", "getsockopt", "getsockname", "getpeername",
    # Kernel debug / BPF / fault-injection / cross-process memory
    "ptrace", "bpf", "userfaultfd", "perf_event_open",
    "keyctl", "add_key", "request_key",
    "process_vm_readv", "process_vm_writev", "pidfd_open", "pidfd_getfd",
    "memfd_create", "personality", "modify_ldt", "ioperm", "iopl",
    # Namespace / mount / host / module mutation
    "mount", "umount2", "pivot_root", "chroot", "unshare", "setns",
    "move_mount", "fsopen", "fsconfig", "fsmount", "fspick", "open_tree", "mount_setattr",
    "open_by_handle_at", "name_to_handle_at",
    "kexec_load", "kexec_file_load", "init_module", "finit_module", "delete_module",
    "reboot", "swapon", "swapoff", "acct", "quotactl", "syslog", "vhangup",
    "settimeofday", "clock_settime", "adjtimex", "sethostname", "setdomainname",
    # Non-thread process creation / fd-exec
    "fork", "vfork", "execveat",
)

# Verified against Linux UAPI `<asm/unistd_64.h>` (`x86_64`)
X86_64_SYSCALLS: dict[str, int] = {
    # Specials
    "clone": 56,
    "ioctl": 16,
    # Allowlist
    "read": 0, "write": 1, "open": 2, "close": 3, "stat": 4, "fstat": 5, "lstat": 6,
    "poll": 7, "lseek": 8, "mmap": 9, "mprotect": 10, "munmap": 11, "brk": 12,
    "rt_sigaction": 13, "rt_sigprocmask": 14, "rt_sigreturn": 15,
    "pread64": 17, "pwrite64": 18, "readv": 19, "writev": 20, "access": 21,
    "pipe": 22, "select": 23, "sched_yield": 24, "mremap": 25, "madvise": 28,
    "dup": 32, "dup2": 33, "nanosleep": 35, "getpid": 39,
    "execve": 59, "exit": 60, "wait4": 61, "uname": 63,
    "fcntl": 72, "fsync": 74, "fdatasync": 75, "truncate": 76, "ftruncate": 77,
    "getdents": 78, "getcwd": 79, "chdir": 80, "fchdir": 81, "rename": 82,
    "mkdir": 83, "rmdir": 84, "unlink": 87, "readlink": 89, "umask": 95,
    "gettimeofday": 96, "getrlimit": 97, "getrusage": 98, "sysinfo": 99,
    "getuid": 102, "getgid": 104, "geteuid": 107, "getegid": 108, "getppid": 110,
    "sigaltstack": 131, "statfs": 137, "fstatfs": 138, "arch_prctl": 158,
    "gettid": 186, "tkill": 200, "time": 201, "futex": 202, "sched_getaffinity": 204,
    "epoll_create": 213, "getdents64": 217, "set_tid_address": 218,
    "clock_gettime": 228, "clock_getres": 229, "clock_nanosleep": 230,
    "exit_group": 231, "epoll_wait": 232, "epoll_ctl": 233, "tgkill": 234,
    "waitid": 247, "openat": 257, "mkdirat": 258, "newfstatat": 262, "unlinkat": 263,
    "renameat": 264, "readlinkat": 267, "faccessat": 269, "pselect6": 270, "ppoll": 271,
    "set_robust_list": 273, "get_robust_list": 274, "utimensat": 280, "epoll_pwait": 281,
    "eventfd": 284, "eventfd2": 290, "epoll_create1": 291, "dup3": 292, "pipe2": 293,
    "prlimit64": 302, "getcpu": 309, "renameat2": 316, "getrandom": 318,
    "statx": 332, "rseq": 334, "close_range": 436, "faccessat2": 439,
    # Explicit EPERM blocklist
    "socket": 41, "connect": 42, "accept": 43, "sendto": 44, "recvfrom": 45,
    "sendmsg": 46, "recvmsg": 47, "shutdown": 48, "bind": 49, "listen": 50,
    "getsockname": 51, "getpeername": 52, "socketpair": 53, "setsockopt": 54, "getsockopt": 55,
    "fork": 57, "vfork": 58, "ptrace": 101, "syslog": 103, "personality": 135,
    "vhangup": 153, "modify_ldt": 154, "pivot_root": 155, "adjtimex": 159,
    "chroot": 161, "acct": 163, "settimeofday": 164, "mount": 165, "umount2": 166,
    "swapon": 167, "swapoff": 168, "reboot": 169, "sethostname": 170, "setdomainname": 171,
    "iopl": 172, "ioperm": 173, "init_module": 175, "delete_module": 176, "quotactl": 179,
    "clock_settime": 227, "kexec_load": 246, "add_key": 248, "request_key": 249, "keyctl": 250,
    "unshare": 272, "accept4": 288, "perf_event_open": 298, "recvmmsg": 299,
    "name_to_handle_at": 303, "open_by_handle_at": 304, "sendmmsg": 307, "setns": 308,
    "process_vm_readv": 310, "process_vm_writev": 311, "finit_module": 313,
    "memfd_create": 319, "kexec_file_load": 320, "bpf": 321, "execveat": 322, "userfaultfd": 323,
    "open_tree": 428, "move_mount": 429, "fsopen": 430, "fsconfig": 431, "fsmount": 432,
    "fspick": 433, "pidfd_open": 434, "pidfd_getfd": 438, "mount_setattr": 442,
}

_ARCH_ALIASES: dict[str, str] = {
    "x86_64": "x86_64",
    "amd64": "x86_64",
}


class _BpfBuilder:
    """Symbolic-label classic BPF assembler with strict jump-offset and instruction-limit checks."""

    def __init__(self) -> None:
        self._items: list[tuple] = []

    def label(self, name: str) -> None:
        self._items.append(("label", name))

    def ld_abs_w(self, offset: int) -> None:
        self._items.append(("insn", _BPF_LD | _BPF_W | _BPF_ABS, 0, 0, offset))

    def jmp(self, op: int, k: int, jt: int | str, jf: int | str) -> None:
        self._items.append(("insn", _BPF_JMP | op | _BPF_K, jt, jf, k))

    def ret(self, action: int) -> None:
        self._items.append(("insn", _BPF_RET | _BPF_K, 0, 0, action))

    def assemble(self) -> bytes:
        labels: dict[str, int] = {}
        insns: list[tuple[int, int | str, int | str, int]] = []
        for item in self._items:
            if item[0] == "label":
                lbl = item[1]
                if lbl in labels:
                    raise ValueError(f"Duplicate BPF label: {lbl!r}")
                labels[lbl] = len(insns)
            else:
                insns.append(item[1:])
        if not insns or len(insns) > _BPF_MAXINSNS:
            raise ValueError(f"BPF instruction count out of bounds: {len(insns)}")
        out = bytearray()
        for idx, (code, jt, jf, k) in enumerate(insns):
            if isinstance(jt, str):
                off = labels[jt] - (idx + 1)
                if not (0 <= off <= 255):
                    raise ValueError(f"BPF jt jump to {jt!r} out of u8 range: {off}")
                jt_i = off
            else:
                jt_i = jt
            if isinstance(jf, str):
                off = labels[jf] - (idx + 1)
                if not (0 <= off <= 255):
                    raise ValueError(f"BPF jf jump to {jf!r} out of u8 range: {off}")
                jf_i = off
            else:
                jf_i = jf
            out.extend(struct.pack("<HBBI", code, jt_i, jf_i, k & 0xFFFFFFFF))
        return bytes(out)


def resolve_seccomp_arch(arch: str | None = None) -> str:
    """Resolve and validate certified Linux `x86_64` architecture, failing closed on all others."""
    raw = (arch or platform.machine() or "").strip().lower()
    canon_arch = _ARCH_ALIASES.get(raw)
    if canon_arch != "x86_64":
        raise SeccompUnsupportedArchError(
            f"SECURITY VIOLATION: seccomp-bpf allowlist requires x86_64-unknown-linux-gnu, got {raw!r}"
        )
    return canon_arch


@functools.lru_cache(maxsize=2)
def _compile_x86_64_seccomp_bpf() -> bytes:
    """Compile and cache the `lmr-seccomp-v1` classic BPF bytecode for `x86_64`."""
    overlap = set(ALLOW_SYSCALL_NAMES) & set(EPERM_SYSCALL_NAMES)
    if overlap:
        raise RuntimeError(f"seccomp allowlist/blocklist overlap: {sorted(overlap)}")

    b = _BpfBuilder()

    # 1. Verify seccomp_data.arch == AUDIT_ARCH_X86_64 (blocks 32-bit i386 compat syscalls)
    b.ld_abs_w(_OFF_ARCH)
    b.jmp(_BPF_JEQ, AUDIT_ARCH_X86_64, "arch_ok", 0)
    b.ret(SECCOMP_RET_KILL_PROCESS)
    b.label("arch_ok")

    # 2. Load seccomp_data.nr and block x32 ABI bit (`nr >= 0x40000000`)
    b.ld_abs_w(_OFF_NR)
    b.jmp(_BPF_JGE, _X32_SYSCALL_BIT, 0, "nr_ok")
    b.ret(SECCOMP_RET_KILL_PROCESS)
    b.label("nr_ok")

    # 3. Special rule for `clone`: require `hi32(flags) == 0`, forbid all namespace/ptrace flags,
    #    and require `CLONE_THREAD` (permits runtime pthreads while blocking fork() & nested namespaces).
    b.jmp(_BPF_JEQ, X86_64_SYSCALLS["clone"], 0, "after_clone")
    b.ld_abs_w(_OFF_ARG0_HI)
    b.jmp(_BPF_JEQ, 0, "clone_hi_ok", 0)
    b.ret(SECCOMP_RET_ERRNO | errno.EPERM)
    b.label("clone_hi_ok")
    b.ld_abs_w(_OFF_ARG0_LO)
    b.jmp(_BPF_JSET, CLONE_FORBIDDEN_FLAGS, "clone_deny", 0)
    b.jmp(_BPF_JSET, CLONE_THREAD, "clone_allow", "clone_deny")
    b.label("clone_deny")
    b.ret(SECCOMP_RET_ERRNO | errno.EPERM)
    b.label("clone_allow")
    b.ret(SECCOMP_RET_ALLOW)
    b.label("after_clone")

    # 4. Special rule for `ioctl`: return `ENOTTY` (closes kernel ioctl surface; glibc `isatty()` sees 0)
    b.jmp(_BPF_JEQ, X86_64_SYSCALLS["ioctl"], 0, "after_ioctl")
    b.ret(SECCOMP_RET_ERRNO | errno.ENOTTY)
    b.label("after_ioctl")

    # 5. Verified minimal allowlist -> ALLOW
    for name in ALLOW_SYSCALL_NAMES:
        b.jmp(_BPF_JEQ, X86_64_SYSCALLS[name], 0, 1)
        b.ret(SECCOMP_RET_ALLOW)

    # 6. Explicit high-risk blocklist -> EPERM
    for name in EPERM_SYSCALL_NAMES:
        b.jmp(_BPF_JEQ, X86_64_SYSCALLS[name], 0, 1)
        b.ret(SECCOMP_RET_ERRNO | errno.EPERM)

    # 7. Default for all other / future syscalls (incl. `io_uring_*`, `clone3`, `prctl`) -> ENOSYS
    b.ret(SECCOMP_RET_ERRNO | errno.ENOSYS)
    return b.assemble()


def build_seccomp_bpf(arch: str | None = None) -> bytes:
    """
    Validate `arch` is `x86_64` (defaulting to host `platform.machine()`) and return cached
    `lmr-seccomp-v1` classic BPF bytecode. Raises `SeccompUnsupportedArchError` fail-closed otherwise.
    """
    resolve_seccomp_arch(arch)
    return _compile_x86_64_seccomp_bpf()


@contextlib.contextmanager
def open_seccomp_bpf_fd(arch: str | None = None) -> Iterator[int]:
    """
    Create an anonymous pipe pre-loaded with the compiled `seccomp-bpf` filter and yield its
    read-end file descriptor (suitable for `bwrap --seccomp <FD>` + `Popen(..., pass_fds=(fd,))`).
    Always closes the parent FD on exit so callers never leak descriptors.
    """
    bpf_bytes = build_seccomp_bpf(arch)
    if len(bpf_bytes) > 32768:
        raise RuntimeError(f"seccomp BPF exceeds safe pipe write size: {len(bpf_bytes)} bytes")
    r_fd, w_fd = os.pipe()
    try:
        view = memoryview(bpf_bytes)
        written = 0
        while written < len(bpf_bytes):
            n = os.write(w_fd, view[written:])
            if n <= 0:
                raise OSError("short write while populating seccomp BPF pipe")
            written += n
    except Exception:
        os.close(r_fd)
        raise
    finally:
        os.close(w_fd)
    try:
        yield r_fd
    finally:
        os.close(r_fd)


def seccomp_policy_summary(arch: str | None = None) -> dict[str, object]:
    """Return structured metadata about the active `x86_64` `seccomp-bpf` policy (for diagnostics & audits)."""
    canon_arch = resolve_seccomp_arch(arch)
    bpf = build_seccomp_bpf(canon_arch)
    return {
        "version": SECCOMP_PROFILE_VERSION,
        "arch": canon_arch,
        "audit_arch": hex(AUDIT_ARCH_X86_64),
        "block_x32": True,
        "bpf_instructions": len(bpf) // 8,
        "bpf_bytes": len(bpf),
        "allow_count": len(ALLOW_SYSCALL_NAMES),
        "eperm_count": len(EPERM_SYSCALL_NAMES),
        "clone_policy": "CLONE_THREAD_ONLY_NO_NAMESPACES",
        "ioctl_action": "ENOTTY",
        "default_action": "ENOSYS",
    }
