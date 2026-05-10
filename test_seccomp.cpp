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
 */

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <linux/netlink.h>
#include <seccomp.h>

/*
 * Helper: try to create a socket and report whether it was blocked.
 * Returns 0 if the socket was correctly blocked, 1 if it wasn't.
 */
static int test_socket(const char *label, int domain, int type, int protocol,
                       int expect_blocked)
{
    int fd = socket(domain, type, protocol);
    if (fd < 0 && expect_blocked) {
        printf("  %-42s  BLOCKED (ok)\n", label);
        return 0;
    } else if (fd >= 0 && !expect_blocked) {
        printf("  %-42s  ALLOWED (ok, fd=%d)\n", label, fd);
        close(fd);
        return 0;
    } else if (fd >= 0) {
        printf("  %-42s  ALLOWED *** UNEXPECTED (fd=%d)\n", label, fd);
        close(fd);
        return 1;
    } else {
        printf("  %-42s  BLOCKED *** UNEXPECTED\n", label);
        return 1;
    }
}

extern "C" int seccompme();

int main(void)
{
    /* In a real gateway, this sequence would be:
     *
     *   MPI_Init(&argc, &argv);
     *   landlockme();                   // restrict files + TCP
     *   seccompme();      // close UDP + other gaps
     *   ... read parameter file, run simulation ...
     */

    if (seccompme() != 0) {
        perror("seccompme");
        return EXIT_FAILURE;
    }

    printf("Seccomp filter loaded.  Running self-tests:\n\n");

    int failures = 0;

    /* These should be BLOCKED */
    failures += test_socket("UDP IPv4  (SOCK_DGRAM)",
                            AF_INET, SOCK_DGRAM, 0, 1);
    failures += test_socket("UDP IPv6  (SOCK_DGRAM)",
                            AF_INET6, SOCK_DGRAM, 0, 1);
    failures += test_socket("UDP IPv4  (SOCK_DGRAM|SOCK_NONBLOCK)",
                            AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0, 1);
    failures += test_socket("Raw IPv4  (SOCK_RAW)",
                            AF_INET, SOCK_RAW, 0, 1);
    failures += test_socket("Raw IPv6  (SOCK_RAW)",
                            AF_INET6, SOCK_RAW, 0, 1);
    failures += test_socket("UNIX      (SOCK_STREAM)",
                            AF_UNIX, SOCK_STREAM, 0, 1);
    failures += test_socket("UNIX      (SOCK_DGRAM)",
                            AF_UNIX, SOCK_DGRAM, 0, 1);
    failures += test_socket("Netlink   (SOCK_RAW)",
                            AF_NETLINK, SOCK_RAW, 0, 1);

    /* These should still be ALLOWED */
    failures += test_socket("TCP IPv4  (SOCK_STREAM)",
                            AF_INET, SOCK_STREAM, 0, 0);
    failures += test_socket("TCP IPv6  (SOCK_STREAM)",
                            AF_INET6, SOCK_STREAM, 0, 0);

    printf("\n%s (%d failure%s)\n",
           failures ? "SOME TESTS FAILED" : "ALL TESTS PASSED",
           failures, failures == 1 ? "" : "s");

    return failures ? EXIT_FAILURE : EXIT_SUCCESS;
}
