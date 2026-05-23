// Based on a Claude AI program
// Modified by Steven R. Brandt
// test_landlock.cpp - Tests for landlockme()
// Each test forks a child process because Landlock restrictions are
// permanent and cannot be undone.
//
// Build:
//   g++ -o test_landlock test_landlock.cpp landlockme.cpp 
// Run:
//   ./test_landlock

#define __SANE_USERSPACE_TYPES__
#define _GNU_SOURCE 1
#include <arpa/inet.h>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <iostream>
#include <netinet/in.h>
#include <signal.h>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include "landlock_compat.h"
#include <filesystem>

extern "C" int landlockme();

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

static int g_pass = 0;
static int g_fail = 0;
static int g_skip = 0;

static void clear_env()
{
    unsetenv("LL_FS_RO");
    unsetenv("LL_FS_RW");
    unsetenv("LL_TCP_BIND");
    unsetenv("LL_TCP_CONNECT");
}

// Run fn in a forked child. Returns exit code (0-255) or -1 on error.
static int run_in_child(int (*fn)())
{
    pid_t pid = fork();
    if (pid < 0) { perror("fork"); return -1; }
    if (pid == 0) {
        _exit(fn());
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) { perror("waitpid"); return -1; }
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) {
        std::cerr << "  child killed by signal " << WTERMSIG(status) << std::endl;
        return -1;
    }
    return -1;
}

static void report(const char *name, bool passed)
{
    if (passed) { std::cout << "  PASS: " << name << std::endl; g_pass++; }
    else        { std::cout << "  FAIL: " << name << std::endl; g_fail++; }
}

static bool landlock_available()
{
    long ret = syscall(__NR_landlock_create_ruleset, NULL, 0,
                       LANDLOCK_CREATE_RULESET_VERSION);
    return ret >= 0;
}

static std::string make_tmpdir(const char *tag)
{
    std::string tpl = std::string("/tmp/ll_test_") + tag + "_XXXXXX";
    char buf[256];
    snprintf(buf, sizeof(buf), "%s", tpl.c_str());
    if (!mkdtemp(buf)) { perror("mkdtemp"); return ""; }
    return buf;
}

static int write_file(const std::string &path, const char *content)
{
    int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return -1;
    size_t len = strlen(content);
    ssize_t n = write(fd, content, len);
    close(fd);
    return (n == (ssize_t)len) ? 0 : -1;
}

static std::string read_file(const std::string &path)
{
    int fd = open(path.c_str(), O_RDONLY);
    if (fd < 0) return "";
    char buf[4096];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return "";
    buf[n] = '\0';
    return buf;
}

static int try_bind(int port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr = {};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int ret = bind(fd, (struct sockaddr *)&addr, sizeof(addr));
    close(fd);
    return ret;
}

static int try_connect(int port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in addr = {};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int ret = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    int err = errno;
    close(fd);
    // ECONNREFUSED means kernel allowed the connect but nobody listening
    if (ret < 0 && err == ECONNREFUSED) return 0;
    return ret;
}

static int listen_on(int port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr = {};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) { close(fd); return -1; }
    if (listen(fd, 1) < 0) { close(fd); return -1; }
    return fd;
}

// ---------------------------------------------------------------------------
// Test fixtures
// ---------------------------------------------------------------------------
static std::string g_ro_dir;
static std::string g_rw_dir;
static std::string g_deny_dir;

// ---------------------------------------------------------------------------
// Filesystem tests
// ---------------------------------------------------------------------------

// Test: landlockme returns 0
static int test_landlockme_returns_zero()
{
    clear_env();
    setenv("LL_FS_RO", g_ro_dir.c_str(), 1);
    setenv("LL_FS_RW", g_rw_dir.c_str(), 1);
    setenv("LL_TCP_BIND", "", 1);
    setenv("LL_TCP_CONNECT", "", 1);
    return landlockme();
}

// Test: can read from RO directory
static int test_fs_ro_read()
{
    clear_env();
    setenv("LL_FS_RO", g_ro_dir.c_str(), 1);
    setenv("LL_FS_RW", g_rw_dir.c_str(), 1);
    setenv("LL_TCP_BIND", "", 1);
    setenv("LL_TCP_CONNECT", "", 1);
    if (landlockme() != 0) return 99;
    std::string content = read_file(g_ro_dir + "/ro_file.txt");
    return (content == "readonly content") ? 0 : 1;
}

// Test: cannot write to RO directory
static int test_fs_ro_no_write()
{
    clear_env();
    setenv("LL_FS_RO", g_ro_dir.c_str(), 1);
    setenv("LL_FS_RW", g_rw_dir.c_str(), 1);
    setenv("LL_TCP_BIND", "", 1);
    setenv("LL_TCP_CONNECT", "", 1);
    if (landlockme() != 0) return 99;
    int ret = write_file(g_ro_dir + "/should_fail.txt", "nope");
    return (ret != 0) ? 0 : 1;
}

// Test: cannot create file in RO directory
static int test_fs_ro_no_create()
{
    clear_env();
    setenv("LL_FS_RO", g_ro_dir.c_str(), 1);
    setenv("LL_FS_RW", g_rw_dir.c_str(), 1);
    setenv("LL_TCP_BIND", "", 1);
    setenv("LL_TCP_CONNECT", "", 1);
    if (landlockme() != 0) return 99;
    int fd = open((g_ro_dir + "/new_file.txt").c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) { close(fd); return 1; }
    return 0;
}

// Test: cannot create file in RO directory
static int test_fs_ro_no_create2()
{
    clear_env();
    std::string cwd = std::filesystem::current_path();
    setenv("LL_FS_RO", cwd.c_str(), 1);
    setenv("LL_FS_RW", g_rw_dir.c_str(), 1);
    setenv("LL_TCP_BIND", "", 1);
    setenv("LL_TCP_CONNECT", "", 1);
    printf("test_fs_ro_no_create2()\n");
    printf("  LL_FS_RO=%s\n", cwd.c_str());
    printf("  LL_FS_RW=%s\n", g_rw_dir.c_str());
    if (landlockme() != 0) return 99;
    std::string outfile = cwd + "/new_file.txt";
    printf("  OUTFILE=%s\n", outfile.c_str());
    int fd = open(outfile.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    printf("  fd=%d\n", fd);
    if (fd >= 0) { close(fd); return 1; }
    return 0;
}

// Test: can read and write in RW directory
static int test_fs_rw_read_write()
{
    clear_env();
    setenv("LL_FS_RO", g_ro_dir.c_str(), 1);
    setenv("LL_FS_RW", g_rw_dir.c_str(), 1);
    setenv("LL_TCP_BIND", "", 1);
    setenv("LL_TCP_CONNECT", "", 1);
    if (landlockme() != 0) return 99;
    if (write_file(g_rw_dir + "/rw_test.txt", "hello rw") != 0) return 1;
    std::string content = read_file(g_rw_dir + "/rw_test.txt");
    return (content == "hello rw") ? 0 : 2;
}

// Test: denied directory (not in LL_FS_RO or LL_FS_RW) is inaccessible
static int test_fs_denied_dir()
{
    clear_env();
    setenv("LL_FS_RO", g_ro_dir.c_str(), 1);
    setenv("LL_FS_RW", g_rw_dir.c_str(), 1);
    setenv("LL_TCP_BIND", "", 1);
    setenv("LL_TCP_CONNECT", "", 1);
    if (landlockme() != 0) return 99;
    std::string content = read_file(g_deny_dir + "/deny_file.txt");
    if (content.size() > 0) return 1;
    int ret = write_file(g_deny_dir + "/should_fail.txt", "nope");
    if (ret == 0) return 2;
    return 0;
}

// ---------------------------------------------------------------------------
// Network tests
// ---------------------------------------------------------------------------

static int g_listener_fd = -1;

// Test: can bind on allowed port
static int test_net_bind_allowed()
{
    clear_env();
    setenv("LL_FS_RO", "/usr", 1);
    setenv("LL_FS_RW", "", 1);
    setenv("LL_TCP_BIND", "9901", 1);
    setenv("LL_TCP_CONNECT", "", 1);
    if (landlockme() != 0) return 99;
    return (try_bind(9901) == 0) ? 0 : 1;
}

// Test: cannot bind on port not in LL_TCP_BIND
static int test_net_bind_denied()
{
    clear_env();
    setenv("LL_FS_RO", "/usr", 1);
    setenv("LL_FS_RW", "", 1);
    setenv("LL_TCP_BIND", "9901", 1);
    setenv("LL_TCP_CONNECT", "", 1);
    if (landlockme() != 0) return 99;
    return (try_bind(9902) != 0) ? 0 : 1;
}

// Test: empty LL_TCP_BIND blocks all binding
static int test_net_bind_block_all()
{
    clear_env();
    setenv("LL_FS_RO", "/usr", 1);
    setenv("LL_FS_RW", "", 1);
    setenv("LL_TCP_BIND", "", 1);
    setenv("LL_TCP_CONNECT", "", 1);
    if (landlockme() != 0) return 99;
    return (try_bind(9903) != 0) ? 0 : 1;
}

// Test: multiple ports in LL_TCP_BIND
static int test_net_bind_multiple()
{
    clear_env();
    setenv("LL_FS_RO", "/usr", 1);
    setenv("LL_FS_RW", "", 1);
    setenv("LL_TCP_BIND", "9920:9921:9922", 1);
    setenv("LL_TCP_CONNECT", "", 1);
    if (landlockme() != 0) return 99;
    if (try_bind(9920) != 0) return 1;
    if (try_bind(9921) != 0) return 2;
    if (try_bind(9922) != 0) return 3;
    if (try_bind(9923) == 0) return 4; // should fail
    return 0;
}

// Test: can connect to allowed port
static int test_net_connect_allowed()
{
    clear_env();
    setenv("LL_FS_RO", "/usr", 1);
    setenv("LL_FS_RW", "", 1);
    setenv("LL_TCP_BIND", "", 1);
    setenv("LL_TCP_CONNECT", "9910", 1);
    if (landlockme() != 0) return 99;
    return (try_connect(9910) == 0) ? 0 : 1;
}

// Test: cannot connect to port not in LL_TCP_CONNECT
static int test_net_connect_denied()
{
    clear_env();
    setenv("LL_FS_RO", "/usr", 1);
    setenv("LL_FS_RW", "", 1);
    setenv("LL_TCP_BIND", "", 1);
    setenv("LL_TCP_CONNECT", "9910", 1);
    if (landlockme() != 0) return 99;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return 99;
    struct sockaddr_in addr = {};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(9911);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int ret = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    int err = errno;
    close(fd);
    return (ret < 0 && err == EACCES) ? 0 : 1;
}

// Test: empty LL_TCP_CONNECT blocks all connections
static int test_net_connect_block_all()
{
    clear_env();
    setenv("LL_FS_RO", "/usr", 1);
    setenv("LL_FS_RW", "", 1);
    setenv("LL_TCP_BIND", "", 1);
    setenv("LL_TCP_CONNECT", "", 1);
    if (landlockme() != 0) return 99;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return 99;
    struct sockaddr_in addr = {};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(9912);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int ret = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    int err = errno;
    close(fd);
    return (ret < 0 && err == EACCES) ? 0 : 1;
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

int main()
{
    std::cout << "=== Landlock test suite ===" << std::endl;

    if (!landlock_available()) {
        std::cerr << "Landlock is not supported on this kernel. All tests skipped." << std::endl;
        return 77;
    }

    // Check ABI version
    long abi = syscall(__NR_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
    std::cout << "Landlock ABI version: " << abi << std::endl;
    if (abi < 4) {
        std::cerr << "Landlock ABI v4+ required for network tests (have v" << abi << ")." << std::endl;
        std::cerr << "Network tests will be skipped." << std::endl;
    }

    // Set up test fixtures
    g_ro_dir   = make_tmpdir("ro");
    g_rw_dir   = make_tmpdir("rw");
    g_deny_dir = make_tmpdir("deny");
    if (g_ro_dir.empty() || g_rw_dir.empty() || g_deny_dir.empty()) {
        std::cerr << "Failed to create temp dirs." << std::endl;
        return 1;
    }

    write_file(g_ro_dir + "/ro_file.txt", "readonly content");
    write_file(g_deny_dir + "/deny_file.txt", "secret");

    // Listener for connect tests
    g_listener_fd = listen_on(9910);

    // --- Filesystem tests ---
    std::cout << std::endl << "-- Filesystem tests --" << std::endl;

    report("landlockme returns 0",       run_in_child(test_landlockme_returns_zero) == 0);
    report("RO dir: can read",           run_in_child(test_fs_ro_read) == 0);
    report("RO dir: cannot write",       run_in_child(test_fs_ro_no_write) == 0);
    report("RO dir: cannot create file", run_in_child(test_fs_ro_no_create) == 0);
    report("RO dir: cannot create file2", run_in_child(test_fs_ro_no_create2) == 0);
    report("RW dir: can read and write", run_in_child(test_fs_rw_read_write) == 0);
    report("Denied dir: no access",      run_in_child(test_fs_denied_dir) == 0);

    // --- Network tests (require ABI v4+) ---
    std::cout << std::endl << "-- Network tests --" << std::endl;
    if (abi >= 4) {
        report("Bind: allowed port succeeds",    run_in_child(test_net_bind_allowed) == 0);
        report("Bind: denied port fails",        run_in_child(test_net_bind_denied) == 0);
        report("Bind: block all TCP bind",       run_in_child(test_net_bind_block_all) == 0);
        report("Bind: multiple allowed ports",   run_in_child(test_net_bind_multiple) == 0);
        report("Connect: allowed port succeeds", run_in_child(test_net_connect_allowed) == 0);
        report("Connect: denied port fails",     run_in_child(test_net_connect_denied) == 0);
        report("Connect: block all TCP connect", run_in_child(test_net_connect_block_all) == 0);
    } else {
        const char *reason = "ABI < 4";
        std::cout << "  SKIP: Bind: allowed port succeeds (" << reason << ")" << std::endl; g_skip++;
        std::cout << "  SKIP: Bind: denied port fails (" << reason << ")" << std::endl; g_skip++;
        std::cout << "  SKIP: Bind: block all TCP bind (" << reason << ")" << std::endl; g_skip++;
        std::cout << "  SKIP: Bind: multiple allowed ports (" << reason << ")" << std::endl; g_skip++;
        std::cout << "  SKIP: Connect: allowed port succeeds (" << reason << ")" << std::endl; g_skip++;
        std::cout << "  SKIP: Connect: denied port fails (" << reason << ")" << std::endl; g_skip++;
        std::cout << "  SKIP: Connect: block all TCP connect (" << reason << ")" << std::endl; g_skip++;
    }

    // Clean up
    if (g_listener_fd >= 0) close(g_listener_fd);
    unlink((g_ro_dir + "/ro_file.txt").c_str());
    unlink((g_rw_dir + "/rw_test.txt").c_str());
    unlink((g_deny_dir + "/deny_file.txt").c_str());
    rmdir(g_ro_dir.c_str());
    rmdir(g_rw_dir.c_str());
    rmdir(g_deny_dir.c_str());

    // Summary
    std::cout << std::endl << "=== Results: "
              << g_pass << " passed, "
              << g_fail << " failed, "
              << g_skip << " skipped ===" << std::endl;

    return (g_fail > 0) ? 1 : 0;
}
