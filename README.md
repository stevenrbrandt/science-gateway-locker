[<img src="sglogo-small.jpg">](https://github.com/stevenrbrandt/science-gateway-locker/sglogo-small.jpg)
# science-gateway-locker

A lightweight C++ sandboxing library for Linux that combines Landlock (filesystem and network restrictions) with seccomp-bpf (syscall filtering). Designed for Science Gateway environments where user-submitted code needs to run with minimal privileges.

## Overview

The library provides two functions that can be called from any C++ program:

- **`landlockme()`** — Applies Landlock restrictions to the calling process, limiting filesystem access to specific read-only and read-write paths and restricting TCP bind/connect to specific ports. Configured entirely through environment variables.

- **`seccompme()`** — Installs a seccomp-bpf filter that blocks syscalls Landlock does not cover: UDP and raw sockets, abstract UNIX sockets, netlink sockets, io_uring, eBPF, mount/umount, ptrace, cross-process memory access, memfd_create, and userfaultfd. TCP sockets are left open for Landlock to handle.

The intended usage pattern is to call `landlockme()` first, then `seccompme()`, so that together they form a comprehensive sandbox. Both functions are `extern "C"` and can be called from C code.

## Requirements

- Linux kernel 5.13+ with Landlock enabled (ABI v4+ for network restrictions)
- libseccomp-dev (Debian/Ubuntu) or libseccomp-devel (Fedora/RHEL)
- g++ with C++17 support

## Building

```
make
```

This compiles and runs both test suites. To build without running tests:

```
make test_landlock test_seccomp
```

## Environment variables

`landlockme()` reads the following environment variables to configure the sandbox. All variables are consumed (unset) after being read so the sandboxed process cannot inspect its own policy.

| Variable | Purpose | Example |
|---|---|---|
| `LL_FS_RO` | Colon-separated paths with read-only access | `/usr:/lib:/etc` |
| `LL_FS_RW` | Colon-separated paths with read-write access | `/tmp:/home/user/work` |
| `LL_TCP_BIND` | Colon-separated ports allowed for TCP bind | `8080:8443` |
| `LL_TCP_CONNECT` | Colon-separated ports allowed for TCP connect | `80:443` |

The filesystem variables (`LL_FS_RO`, `LL_FS_RW`) are required. Set them to an empty string to skip that class of restriction (e.g. `LL_FS_RW=""` to deny all writes).

The network variables are optional. Their behavior depends on whether they are set:

- **Unset** — Landlock does not restrict that operation (all ports allowed).
- **Empty string** (`""`) — Landlock restricts the operation but no ports are whitelisted (all ports blocked).
- **Port list** (`"80:443"`) — Only the listed ports are allowed; all others are blocked.

## Example

```cpp
#include <stdlib.h>

extern "C" int landlockme();
extern "C" int seccompme();

int main() {
    // Allow reading from /usr and /etc, writing to /tmp only.
    // Allow TCP connections to ports 80 and 443 only.
    // Block all TCP bind.
    setenv("LL_FS_RO", "/usr:/etc:/lib", 1);
    setenv("LL_FS_RW", "/tmp", 1);
    setenv("LL_TCP_BIND", "", 1);
    setenv("LL_TCP_CONNECT", "80:443", 1);

    if (landlockme() != 0) return 1;
    if (seccompme() != 0) return 1;

    // From here on, the process is sandboxed.
    // ...
    return 0;
}
```

## Files

| File | Description |
|---|---|
| `landlockme.cpp` | Landlock sandbox implementation |
| `seccompme.cpp` | Seccomp-bpf filter implementation |
| `landlock_compat.h` | Self-contained Landlock definitions (works with older kernel headers) |
| `test_landlock.cpp` | Test suite for Landlock (filesystem and network, 13 tests) |
| `test_seccomp.cpp` | Test suite for seccomp (socket type filtering, 10 tests) |
| `Makefile` | Build and test |

## How it works

**Landlock** is a Linux Security Module that lets unprivileged processes restrict their own filesystem and network access. `landlockme()` creates a Landlock ruleset, populates it with the paths and ports from the environment variables, then calls `landlock_restrict_self()` to apply the restrictions permanently. It also sets `PR_SET_NO_NEW_PRIVS` so that child processes cannot escape the sandbox via setuid binaries.

**Seccomp-bpf** filters syscalls at the kernel boundary. `seccompme()` installs a default-allow policy that explicitly blocks dangerous syscalls Landlock cannot cover. Blocked calls return `EACCES` rather than killing the process, so the sandboxed program can handle the error gracefully.

## License

BSD 3-Clause. See [LICENSE](LICENSE) for details.

The Landlock sandboxer code is based on the [kernel sample](https://android.googlesource.com/kernel/common/+/refs/heads/android-mainline/samples/landlock/sandboxer.c) by Mickaël Salaün.
