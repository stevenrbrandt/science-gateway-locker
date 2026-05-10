/*
 * Based on a Claude AI program
 * Modified by Steven R. Brandt
 * seccompme.cpp — Seccomp-bpf filter that complements Landlock
 * in a Science Gateway setting.  Blocks syscalls that Landlock does
 * not restrict: UDP sockets, raw sockets, abstract UNIX sockets,
 * netlink sockets, io_uring, eBPF, mount, ptrace, cross-process
 * memory access, memfd_create, and userfaultfd.
 *
 * Requires: libseccomp-dev (apt) or libseccomp-devel (dnf)
 *
 * Call seccompme() after landlockme() to close the
 * remaining gaps Landlock does not cover.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <linux/netlink.h>
#include <seccomp.h>
#include <iostream>

/*
 * Install a seccomp-bpf filter that:
 *
 *   --- Networking gaps ---
 *   1.  Blocks socket(AF_INET,  SOCK_DGRAM, …)  — IPv4 UDP
 *   2.  Blocks socket(AF_INET6, SOCK_DGRAM, …)  — IPv6 UDP
 *   3.  Blocks socket(AF_INET,  SOCK_RAW,   …)  — IPv4 raw sockets
 *   4.  Blocks socket(AF_INET6, SOCK_RAW,   …)  — IPv6 raw sockets
 *   5.  Blocks socket(AF_UNIX,  …)               — abstract UNIX sockets
 *   6.  Blocks socket(AF_NETLINK, …)              — netlink sockets
 *
 *   --- Kernel subsystem bypasses ---
 *   7.  Blocks io_uring_setup / enter / register
 *   8.  Blocks bpf
 *   9.  Blocks mount / umount2
 *
 *   --- Process inspection / manipulation ---
 *   10. Blocks ptrace
 *   11. Blocks process_vm_readv / process_vm_writev
 *
 *   --- Miscellaneous ---
 *   12. Blocks memfd_create    — in-memory code execution
 *   13. Blocks userfaultfd     — exploitation primitive
 *
 * Returns 0 on success, -1 on error (errno is set).
 */
extern "C" int seccompme(void)
{
    /* Start with a default-allow policy; we only deny specific calls. */
    scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_ALLOW);
    if (ctx == NULL)
        return -1;

    int rc = 0;

    /* ----------------------------------------------------------------
     * 1-2. Block UDP (IPv4 + IPv6)
     *
     * SOCK_DGRAM may be ORed with SOCK_NONBLOCK / SOCK_CLOEXEC,
     * so we mask with 0x0F to catch all variants.
     * ---------------------------------------------------------------- */
    rc |= seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EACCES),
                           SCMP_SYS(socket), 2,
                           SCMP_A0(SCMP_CMP_EQ, AF_INET),
                           SCMP_A1(SCMP_CMP_MASKED_EQ, 0x0F, SOCK_DGRAM));

    rc |= seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EACCES),
                           SCMP_SYS(socket), 2,
                           SCMP_A0(SCMP_CMP_EQ, AF_INET6),
                           SCMP_A1(SCMP_CMP_MASKED_EQ, 0x0F, SOCK_DGRAM));

    /* ----------------------------------------------------------------
     * 3-4. Block raw sockets (IPv4 + IPv6)
     *
     * Prevents hand-crafted packets (ICMP covert channels, raw UDP
     * that would bypass rule 1-2, etc.).  Normally requires
     * CAP_NET_RAW, but defense in depth.
     * ---------------------------------------------------------------- */
    rc |= seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EACCES),
                           SCMP_SYS(socket), 2,
                           SCMP_A0(SCMP_CMP_EQ, AF_INET),
                           SCMP_A1(SCMP_CMP_MASKED_EQ, 0x0F, SOCK_RAW));

    rc |= seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EACCES),
                           SCMP_SYS(socket), 2,
                           SCMP_A0(SCMP_CMP_EQ, AF_INET6),
                           SCMP_A1(SCMP_CMP_MASKED_EQ, 0x0F, SOCK_RAW));

    /* ----------------------------------------------------------------
     * 5. Block UNIX domain sockets
     *
     * Abstract-namespace UNIX sockets are not filesystem paths, so
     * Landlock cannot restrict them.  A sandboxed process could use
     * them to reach D-Bus or other local services and pass file
     * descriptors via SCM_RIGHTS.  Safe to block after MPI_Init()
     * when using MPICH (which uses TCP, not UNIX sockets).
     * ---------------------------------------------------------------- */
    rc |= seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EACCES),
                           SCMP_SYS(socket), 1,
                           SCMP_A0(SCMP_CMP_EQ, AF_UNIX));

    /* ----------------------------------------------------------------
     * 6. Block netlink sockets
     *
     * Netlink allows querying and modifying routing tables, firewall
     * rules, and network interface configuration.  Scientific codes
     * do not need it after initialization.
     * ---------------------------------------------------------------- */
    rc |= seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EACCES),
                           SCMP_SYS(socket), 1,
                           SCMP_A0(SCMP_CMP_EQ, AF_NETLINK));

    /* ----------------------------------------------------------------
     * 7. Block io_uring
     *
     * io_uring performs I/O through kernel worker threads that have
     * historically bypassed LSM hooks, including Landlock's.
     * ---------------------------------------------------------------- */
    rc |= seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EACCES),
                           SCMP_SYS(io_uring_setup), 0);
    rc |= seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EACCES),
                           SCMP_SYS(io_uring_enter), 0);
    rc |= seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EACCES),
                           SCMP_SYS(io_uring_register), 0);

    /* ----------------------------------------------------------------
     * 8. Block bpf
     *
     * eBPF programs run inside the kernel and can inspect/modify
     * network packets and read kernel memory.  Multiple privilege-
     * escalation CVEs have involved bpf.
     * ---------------------------------------------------------------- */
    rc |= seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EACCES),
                           SCMP_SYS(bpf), 0);

    /* ----------------------------------------------------------------
     * 9. Block mount / umount
     *
     * Prevents bind-mount tricks that could remap restricted paths
     * to Landlock-allowed locations.
     * ---------------------------------------------------------------- */
    rc |= seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EACCES),
                           SCMP_SYS(mount), 0);
    rc |= seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EACCES),
                           SCMP_SYS(umount2), 0);

    /* ----------------------------------------------------------------
     * 10. Block ptrace
     *
     * ptrace allows a process to inspect and control another process
     * under the same UID (subject to ptrace_scope).  An attacker
     * could steal file descriptors or make syscalls on behalf of a
     * less-restricted process.  The CIS Benchmarks recommend
     * restricting ptrace_scope (Level 1), but blocking the syscall
     * outright removes the risk regardless of the sysctl setting.
     * ---------------------------------------------------------------- */
    rc |= seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EACCES),
                           SCMP_SYS(ptrace), 0);

    /* ----------------------------------------------------------------
     * 11. Block process_vm_readv / process_vm_writev
     *
     * These allow direct cross-process memory access without ptrace,
     * subject to the same UID and ptrace_scope checks.  Block them
     * for the same reasons as ptrace.
     * ---------------------------------------------------------------- */
    rc |= seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EACCES),
                           SCMP_SYS(process_vm_readv), 0);
    rc |= seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EACCES),
                           SCMP_SYS(process_vm_writev), 0);

    /* ----------------------------------------------------------------
     * 12. Block memfd_create
     *
     * Creates anonymous in-memory files with no filesystem path,
     * bypassing Landlock's path-based restrictions.  Commonly used
     * by malware for fileless code execution via fexecve().
     * ---------------------------------------------------------------- */
    rc |= seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EACCES),
                           SCMP_SYS(memfd_create), 0);

    /* ----------------------------------------------------------------
     * 13. Block userfaultfd
     *
     * Lets userspace handle page faults, giving fine-grained control
     * over memory-access timing.  Used as a primitive in kernel
     * race-condition exploits.  No scientific code needs it.
     * ---------------------------------------------------------------- */
    rc |= seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EACCES),
                           SCMP_SYS(userfaultfd), 0);

    /* ---- Load the filter ---- */

    if (rc != 0) {
        seccomp_release(ctx);
        errno = EINVAL;
        return -1;
    }

    rc = seccomp_load(ctx);
    seccomp_release(ctx);

    if (rc < 0) {
        errno = -rc;
        return -1;
    }
    std::cout << "<<SECCOMPED>>" << std::endl;

    return 0;
}
