// Based on https://android.googlesource.com/kernel/common/+/refs/heads/android-mainline/samples/landlock/sandboxer.c
// Modified by Steven R. Brandt
// SPDX-License-Identifier: BSD-3-Clause
#define __SANE_USERSPACE_TYPES__
#define _GNU_SOURCE 1
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include "landlock_compat.h"
#include <linux/prctl.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <assert.h>
#include <iostream>
#include <vector>
#include <string>

static inline int
ll_create_ruleset(const struct landlock_ruleset_attr *const attr,
                  const size_t size, const __u32 flags)
{
    return syscall(__NR_landlock_create_ruleset, attr, size, flags);
}

static inline int ll_add_rule(const int ruleset_fd,
                               const int rule_type,
                               const void *const rule_attr,
                               const __u32 flags)
{
    return syscall(__NR_landlock_add_rule, ruleset_fd, rule_type, rule_attr, flags);
}

static inline int ll_restrict_self(const int ruleset_fd, const __u32 flags)
{
    return syscall(__NR_landlock_restrict_self, ruleset_fd, flags);
}

std::string GetEnv(const char *env_key) {
    const char *env_value = getenv(env_key);
    if (env_value == nullptr)
        return "";
    return env_value;
}

const char *ENV_FS_RO_NAME = "LL_FS_RO";
const char *ENV_FS_RW_NAME = "LL_FS_RW";
const char *ENV_TCP_BIND_NAME = "LL_TCP_BIND";
const char *ENV_TCP_CONNECT_NAME = "LL_TCP_CONNECT";
const char ENV_DELIMITER = ':';

static void parse_path(const std::string& env_path, std::vector<std::string>& path_list)
{
    std::string::size_type pos0 = 0, pos1 = 0;
    while ((pos1 = env_path.find(ENV_DELIMITER, pos0)) != std::string::npos) {
        path_list.push_back(env_path.substr(pos0, pos1 - pos0));
        pos0 = pos1 + 1;
    }
    path_list.push_back(env_path.substr(pos0));
}

const int ACCESS_FILE =
    LANDLOCK_ACCESS_FS_EXECUTE |
    LANDLOCK_ACCESS_FS_WRITE_FILE |
    LANDLOCK_ACCESS_FS_READ_FILE;

static int populate_ruleset_fs(
    const char *const env_var,
    const int ruleset_fd,
    const __u64 allowed_access)
{
    int ret = 1;
    std::string env_path_name;
    struct landlock_path_beneath_attr path_beneath = {
        .parent_fd = -1,
    };
    env_path_name = GetEnv(env_var);
    unsetenv(env_var);
    std::vector<std::string> path_list;
    parse_path(env_path_name, path_list);
    if (path_list.size() == 1 && path_list[0].size() == 0) {
        ret = 0;
    } else {
        ret = 0;
        for (size_t i = 0; i < path_list.size(); i++) {
            struct stat statbuf;
            path_beneath.parent_fd = open(path_list[i].c_str(), O_PATH | O_CLOEXEC);
            if (path_beneath.parent_fd < 0) {
                std::cerr << "Failed to open " << path_list[i] << ": " << strerror(errno) << std::endl;
                ret = 10;
                break;
            }
            if (fstat(path_beneath.parent_fd, &statbuf)) {
                close(path_beneath.parent_fd);
                ret = 11;
                break;
            }
            path_beneath.allowed_access = allowed_access;
            if (!S_ISDIR(statbuf.st_mode))
                path_beneath.allowed_access &= ACCESS_FILE;
            if (ll_add_rule(ruleset_fd, LANDLOCK_RULE_PATH_BENEATH, &path_beneath, 0)) {
                std::cerr << "Failed to update the ruleset with " << path_list[i] << ": " << strerror(errno) << std::endl;
                close(path_beneath.parent_fd);
                ret = 12;
                break;
            }
            close(path_beneath.parent_fd);
        }
    }
    return ret;
}

static int populate_ruleset_net(const char *const env_var, const int ruleset_fd,
                                const __u64 allowed_access)
{
    int ret = 1;
    struct landlock_net_port_attr net_port = {
        .allowed_access = allowed_access,
        .port = 0,
    };
    std::string env_port_name = GetEnv(env_var);
    unsetenv(env_var);
    std::vector<std::string> port_list;
    parse_path(env_port_name, port_list);
    if (port_list.size() == 1 && port_list[0].size() == 0) {
        ret = 0;
    } else {
        ret = 0;
        for (size_t i = 0; i < port_list.size(); i++) {
            net_port.port = atoi(port_list[i].c_str());
            if (ll_add_rule(ruleset_fd, LANDLOCK_RULE_NET_PORT, &net_port, 0)) {
                std::cerr << "Failed to update the ruleset with port "
                          << net_port.port << " " << strerror(errno) << std::endl;
                ret = 13;
                break;
            }
        }
    }
    return ret;
}

const int ACCESS_FS_ROUGHLY_READ =
    LANDLOCK_ACCESS_FS_EXECUTE |
    LANDLOCK_ACCESS_FS_READ_FILE |
    LANDLOCK_ACCESS_FS_READ_DIR;

const int ACCESS_FS_ROUGHLY_WRITE =
    LANDLOCK_ACCESS_FS_WRITE_FILE |
    LANDLOCK_ACCESS_FS_REMOVE_DIR |
    LANDLOCK_ACCESS_FS_REMOVE_FILE |
    LANDLOCK_ACCESS_FS_MAKE_CHAR |
    LANDLOCK_ACCESS_FS_MAKE_DIR |
    LANDLOCK_ACCESS_FS_MAKE_REG |
    LANDLOCK_ACCESS_FS_MAKE_SOCK |
    LANDLOCK_ACCESS_FS_MAKE_FIFO |
    LANDLOCK_ACCESS_FS_MAKE_BLOCK |
    LANDLOCK_ACCESS_FS_MAKE_SYM;

const int LANDLOCK_ABI_LAST = 4;

extern "C" int landlockme()
{
    int ruleset_fd, abi;
    __u64 access_fs_ro = ACCESS_FS_ROUGHLY_READ,
          access_fs_rw = ACCESS_FS_ROUGHLY_READ | ACCESS_FS_ROUGHLY_WRITE;
    struct landlock_ruleset_attr ruleset_attr = {
        .handled_access_fs = access_fs_rw,
        .handled_access_net = LANDLOCK_ACCESS_NET_BIND_TCP |
                              LANDLOCK_ACCESS_NET_CONNECT_TCP,
    };
    abi = ll_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 0) {
        const int err = errno;
        std::cerr << "Failed to check Landlock compatibility" << std::endl;
        switch (err) {
        case ENOSYS:
            std::cerr << "Hint: Landlock is not supported by the current kernel." << std::endl;
            break;
        case EOPNOTSUPP:
            std::cerr << "Hint: Landlock is currently disabled." << std::endl;
            break;
        }
        return 1;
    }
    assert(abi >= LANDLOCK_ABI_LAST);
    access_fs_ro &= ruleset_attr.handled_access_fs;
    access_fs_rw &= ruleset_attr.handled_access_fs;

    /* Use raw getenv here: nullptr (unset) means "don't restrict",
     * while "" (empty) means "restrict but allow nothing" (block all). */
    if (!getenv(ENV_TCP_BIND_NAME)) {
        ruleset_attr.handled_access_net &= ~LANDLOCK_ACCESS_NET_BIND_TCP;
    }
    if (!getenv(ENV_TCP_CONNECT_NAME)) {
        ruleset_attr.handled_access_net &= ~LANDLOCK_ACCESS_NET_CONNECT_TCP;
    }

    ruleset_fd = ll_create_ruleset(&ruleset_attr, sizeof(ruleset_attr), 0);
    if (ruleset_fd < 0) {
        std::cerr << "Failed to create a ruleset" << std::endl;
        return 1;
    }
    if (populate_ruleset_fs(ENV_FS_RO_NAME, ruleset_fd, access_fs_ro))
        return 1;
    if (populate_ruleset_fs(ENV_FS_RW_NAME, ruleset_fd, access_fs_rw))
        return 2;
    if (populate_ruleset_net(ENV_TCP_BIND_NAME, ruleset_fd, LANDLOCK_ACCESS_NET_BIND_TCP))
        return 3;
    if (populate_ruleset_net(ENV_TCP_CONNECT_NAME, ruleset_fd, LANDLOCK_ACCESS_NET_CONNECT_TCP))
        return 4;
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) {
        std::cerr << "Failed to restrict privileges" << std::endl;
        return 5;
    }
    if (ll_restrict_self(ruleset_fd, 0)) {
        std::cerr << "Failed to enforce ruleset" << std::endl;
        return 6;
    }
    close(ruleset_fd);
    std::cout << "<<LOCKED>>" << std::endl;
    return 0;
}
