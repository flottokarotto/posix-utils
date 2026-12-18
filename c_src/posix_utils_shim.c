/* SPDX-License-Identifier: 0BSD */

#define _GNU_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <ifaddrs.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pwd.h>
#include <stdalign.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/statvfs.h>
#include <sys/sysinfo.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifdef __GLIBC__
#include <malloc.h>
#endif

/* ========================================================================= */
/* Errno                                                                     */
/* ========================================================================= */

void pu_set_errno(int err) {
    errno = err;
}

int pu_is_would_block(int err) {
    return (err == EAGAIN || err == EWOULDBLOCK) ? 1 : 0;
}

int pu_strerror_r(int errnum, char *buf, size_t buflen) {
    if (buf == NULL || buflen == 0) {
        errno = EINVAL;
        return -1;
    }

#if defined(__GLIBC__)
    char *msg = strerror_r(errnum, buf, buflen);
    if (msg == NULL) {
        buf[0] = '\0';
        return -1;
    }
    if (msg != buf) {
        snprintf(buf, buflen, "%s", msg);
    } else {
        buf[buflen - 1] = '\0';
    }
    return 0;
#else
    int rc = strerror_r(errnum, buf, buflen);
    buf[buflen - 1] = '\0';
    return (rc == 0) ? 0 : -1;
#endif
}

/* ========================================================================= */
/* Time / Clock Adjustment                                                   */
/* ========================================================================= */

static void normalize_timespec(int64_t *sec, int64_t *nsec) {
    int64_t s = *sec;
    int64_t ns = *nsec;
    if (ns >= 1000000000LL || ns <= -1000000000LL) {
        s += ns / 1000000000LL;
        ns %= 1000000000LL;
    }
    if (ns < 0) {
        s -= 1;
        ns += 1000000000LL;
    }
    *sec = s;
    *nsec = ns;
}

static int abs_exceeds_limit(int64_t sec, int64_t nsec, int64_t max_sec, int64_t max_nsec) {
    uint64_t abs_sec;
    uint64_t abs_nsec;

    if (sec >= 0) {
        abs_sec = (uint64_t)sec;
        abs_nsec = (uint64_t)nsec;
    } else if (nsec == 0) {
        abs_sec = (uint64_t)(-(sec + 1)) + 1ULL;
        abs_nsec = 0ULL;
    } else {
        abs_sec = (uint64_t)(-(sec + 1));
        abs_nsec = (uint64_t)(1000000000LL - nsec);
    }

    if (abs_sec > (uint64_t)max_sec) {
        return 1;
    }
    if (abs_sec == (uint64_t)max_sec && abs_nsec > (uint64_t)max_nsec) {
        return 1;
    }
    return 0;
}

static int slew_via_adjtime(int64_t sec, int64_t nsec) {
    int64_t usec = (nsec + 500LL) / 1000LL;
    if (usec >= 1000000LL) {
        sec += 1;
        usec -= 1000000LL;
    }
    struct timeval delta;
    delta.tv_sec = (time_t)sec;
    delta.tv_usec = (suseconds_t)usec;
    return adjtime(&delta, NULL);
}

int pu_adjust_clock(
    int64_t offset_sec,
    int64_t offset_nsec,
    int64_t max_slew_sec,
    int64_t max_slew_nsec,
    int *was_stepped
) {
    if (was_stepped != NULL) {
        *was_stepped = 0;
    }
    if (max_slew_sec < 0 || (max_slew_sec == 0 && max_slew_nsec < 0)) {
        errno = EINVAL;
        return -1;
    }

    normalize_timespec(&offset_sec, &offset_nsec);
    normalize_timespec(&max_slew_sec, &max_slew_nsec);
    if (max_slew_sec < 0) {
        errno = EINVAL;
        return -1;
    }

    if (!abs_exceeds_limit(offset_sec, offset_nsec, max_slew_sec, max_slew_nsec)) {
        if (was_stepped != NULL) {
            *was_stepped = 0;
        }
        return slew_via_adjtime(offset_sec, offset_nsec);
    }

    struct timespec now;
    if (clock_gettime(CLOCK_REALTIME, &now) != 0) {
        return -1;
    }

    int64_t target_sec = (int64_t)now.tv_sec + offset_sec;
    int64_t target_nsec = (int64_t)now.tv_nsec + offset_nsec;
    normalize_timespec(&target_sec, &target_nsec);

    struct timespec target;
    target.tv_sec = (time_t)target_sec;
    target.tv_nsec = (long)target_nsec;

    if (was_stepped != NULL) {
        *was_stepped = 1;
    }
    return clock_settime(CLOCK_REALTIME, &target);
}

int pu_set_clock(
    int64_t target_sec,
    int64_t target_nsec,
    int64_t max_slew_sec,
    int64_t max_slew_nsec,
    int *was_stepped
) {
    if (was_stepped != NULL) {
        *was_stepped = 0;
    }
    if (target_nsec < 0 || target_nsec >= 1000000000LL) {
        errno = EINVAL;
        return -1;
    }
    if (max_slew_sec < 0 || (max_slew_sec == 0 && max_slew_nsec < 0)) {
        errno = EINVAL;
        return -1;
    }

    normalize_timespec(&max_slew_sec, &max_slew_nsec);
    if (max_slew_sec < 0) {
        errno = EINVAL;
        return -1;
    }

    struct timespec now;
    if (clock_gettime(CLOCK_REALTIME, &now) != 0) {
        return -1;
    }

    int64_t offset_sec = target_sec - (int64_t)now.tv_sec;
    int64_t offset_nsec = target_nsec - (int64_t)now.tv_nsec;
    normalize_timespec(&offset_sec, &offset_nsec);

    if (!abs_exceeds_limit(offset_sec, offset_nsec, max_slew_sec, max_slew_nsec)) {
        if (was_stepped != NULL) {
            *was_stepped = 0;
        }
        return slew_via_adjtime(offset_sec, offset_nsec);
    }

    struct timespec target;
    target.tv_sec = (time_t)target_sec;
    target.tv_nsec = (long)target_nsec;

    if (was_stepped != NULL) {
        *was_stepped = 1;
    }
    return clock_settime(CLOCK_REALTIME, &target);
}

int pu_remaining_slew(int64_t *sec_out, int64_t *usec_out) {
    struct timeval olddelta;
    olddelta.tv_sec = 0;
    olddelta.tv_usec = 0;
    if (adjtime(NULL, &olddelta) != 0) {
        return -1;
    }
    if (sec_out != NULL) {
        *sec_out = (int64_t)olddelta.tv_sec;
    }
    if (usec_out != NULL) {
        *usec_out = (int64_t)olddelta.tv_usec;
    }
    return 0;
}

/* ========================================================================= */
/* Memory & Malloc                                                           */
/* ========================================================================= */

void pu_explicit_bzero(void *ptr, size_t len) {
    if (ptr != NULL && len > 0) {
        explicit_bzero(ptr, len);
    }
}

int pu_mallopt(int opt_index, int value) {
#ifdef __GLIBC__
    int param = 0;
    switch (opt_index) {
        case 0: param = M_TRIM_THRESHOLD; break;
        case 1: param = M_TOP_PAD; break;
        case 2: param = M_MMAP_THRESHOLD; break;
        case 3: param = M_MMAP_MAX; break;
        case 4: param = M_CHECK_ACTION; break;
        case 5: param = M_PERTURB; break;
        case 6: param = M_ARENA_TEST; break;
        case 7: param = M_ARENA_MAX; break;
        case 8: param = M_MXFAST; break;
        default:
            errno = EINVAL;
            return 0;
    }
    return mallopt(param, value);
#else
    (void)opt_index;
    (void)value;
    errno = ENOSYS;
    return 0;
#endif
}

int pu_malloc_trim(size_t pad) {
#ifdef __GLIBC__
    return malloc_trim(pad);
#else
    (void)pad;
    return 0;
#endif
}

/* ========================================================================= */
/* Process, Credentials & Subprocess                                         */
/* ========================================================================= */

uint32_t pu_getuid(void) {
    return (uint32_t)getuid();
}

uint32_t pu_geteuid(void) {
    return (uint32_t)geteuid();
}

uint32_t pu_getgid(void) {
    return (uint32_t)getgid();
}

uint32_t pu_getegid(void) {
    return (uint32_t)getegid();
}

int pu_setuid(uint32_t uid) {
    return setuid((uid_t)uid);
}

int pu_setgid(uint32_t gid) {
    return setgid((gid_t)gid);
}

int pu_drop_privileges_permanent(uint32_t target_uid, uint32_t target_gid, int use_real_ids) {
    uid_t uid = use_real_ids ? getuid() : (uid_t)target_uid;
    gid_t gid = use_real_ids ? getgid() : (gid_t)target_gid;

    if (uid == 0) {
        errno = EPERM;
        return -1;
    }

    if (geteuid() == 0) {
        if (setgroups(0, NULL) != 0) {
            return -1;
        }
    }

    if (setresgid(gid, gid, gid) != 0) {
        return -1;
    }

    if (setresuid(uid, uid, uid) != 0) {
        return -1;
    }

    if (geteuid() != uid || getuid() != uid || getegid() != gid || getgid() != gid) {
        errno = EPERM;
        return -1;
    }

    /* Verify root cannot be regained (CERT POS37-C). */
    if (setuid(0) != -1) {
        errno = EPERM;
        return -1;
    }

    return 0;
}

int pu_daemon(int nochdir, int noclose) {
    return daemon(nochdir, noclose);
}

typedef struct {
    int32_t exit_code;
    int32_t term_signal;
    char *stdout_buf;
    size_t stdout_len;
    char *stderr_buf;
    size_t stderr_len;
} pu_spawn_result_t;

static int append_chunk(char **buf, size_t *len, size_t *cap, const char *data, size_t n) {
    if (*len + n + 1 > *cap) {
        size_t new_cap = (*cap == 0) ? 4096 : *cap;
        while (new_cap < *len + n + 1) {
            if (new_cap > (SIZE_MAX / 2)) {
                errno = ENOMEM;
                return -1;
            }
            new_cap *= 2;
        }
        char *new_buf = realloc(*buf, new_cap);
        if (new_buf == NULL) {
            return -1;
        }
        *buf = new_buf;
        *cap = new_cap;
    }
    if (n > 0) {
        memcpy(*buf + *len, data, n);
        *len += n;
    }
    (*buf)[*len] = '\0';
    return 0;
}

static void close_fd_safe(int *fd) {
    if (*fd >= 0) {
        close(*fd);
        *fd = -1;
    }
}

void pu_spawn_result_free(pu_spawn_result_t *res) {
    if (res == NULL) {
        return;
    }
    free(res->stdout_buf);
    free(res->stderr_buf);
    res->stdout_buf = NULL;
    res->stderr_buf = NULL;
    res->stdout_len = 0;
    res->stderr_len = 0;
}

int pu_spawn(const char *const argv[], int merge_stderr, pu_spawn_result_t *out) {
    if (argv == NULL || argv[0] == NULL || out == NULL) {
        errno = EINVAL;
        return -1;
    }

    memset(out, 0, sizeof(*out));
    out->exit_code = -1;
    out->term_signal = 0;

    int stdout_pipe[2] = {-1, -1};
    int stderr_pipe[2] = {-1, -1};

    if (pipe2(stdout_pipe, O_CLOEXEC) != 0) {
        return -1;
    }
    if (!merge_stderr) {
        if (pipe2(stderr_pipe, O_CLOEXEC) != 0) {
            int saved = errno;
            close_fd_safe(&stdout_pipe[0]);
            close_fd_safe(&stdout_pipe[1]);
            errno = saved;
            return -1;
        }
    }

    pid_t pid = fork();
    if (pid < 0) {
        int saved = errno;
        close_fd_safe(&stdout_pipe[0]);
        close_fd_safe(&stdout_pipe[1]);
        close_fd_safe(&stderr_pipe[0]);
        close_fd_safe(&stderr_pipe[1]);
        errno = saved;
        return -1;
    }

    if (pid == 0) {
        /* Child process */
        close_fd_safe(&stdout_pipe[0]);
        if (dup2(stdout_pipe[1], STDOUT_FILENO) < 0) {
            _exit(127);
        }
        if (merge_stderr) {
            if (dup2(stdout_pipe[1], STDERR_FILENO) < 0) {
                _exit(127);
            }
            close_fd_safe(&stdout_pipe[1]);
        } else {
            close_fd_safe(&stdout_pipe[1]);
            close_fd_safe(&stderr_pipe[0]);
            if (dup2(stderr_pipe[1], STDERR_FILENO) < 0) {
                _exit(127);
            }
            close_fd_safe(&stderr_pipe[1]);
        }

        execvp(argv[0], (char *const *)argv);
        _exit(127);
    }

    /* Parent process */
    close_fd_safe(&stdout_pipe[1]);
    if (!merge_stderr) {
        close_fd_safe(&stderr_pipe[1]);
    }

    size_t out_cap = 0;
    size_t err_cap = 0;
    if (append_chunk(&out->stdout_buf, &out->stdout_len, &out_cap, "", 0) != 0 ||
        append_chunk(&out->stderr_buf, &out->stderr_len, &err_cap, "", 0) != 0) {
        int saved = errno;
        close_fd_safe(&stdout_pipe[0]);
        close_fd_safe(&stderr_pipe[0]);
        (void)waitpid(pid, NULL, 0);
        pu_spawn_result_free(out);
        errno = saved;
        return -1;
    }

    struct pollfd pfds[2];
    pfds[0].fd = stdout_pipe[0];
    pfds[0].events = POLLIN;
    pfds[0].revents = 0;
    pfds[1].fd = merge_stderr ? -1 : stderr_pipe[0];
    pfds[1].events = POLLIN;
    pfds[1].revents = 0;

    char tmp[4096];
    int io_err = 0;

    while (pfds[0].fd >= 0 || pfds[1].fd >= 0) {
        int ready = poll(pfds, 2, -1);
        if (ready < 0) {
            if (errno == EINTR) {
                continue;
            }
            io_err = errno;
            break;
        }

        for (int i = 0; i < 2; i++) {
            if (pfds[i].fd < 0) {
                continue;
            }
            if (pfds[i].revents & (POLLIN | POLLHUP | POLLERR)) {
                ssize_t n = read(pfds[i].fd, tmp, sizeof(tmp));
                if (n > 0) {
                    int rc = (i == 0)
                        ? append_chunk(&out->stdout_buf, &out->stdout_len, &out_cap, tmp, (size_t)n)
                        : append_chunk(&out->stderr_buf, &out->stderr_len, &err_cap, tmp, (size_t)n);
                    if (rc != 0) {
                        io_err = errno;
                        break;
                    }
                } else if (n == 0) {
                    close_fd_safe(&pfds[i].fd);
                } else if (errno != EINTR) {
                    io_err = errno;
                    close_fd_safe(&pfds[i].fd);
                }
            }
        }
        if (io_err != 0) {
            break;
        }
    }

    close_fd_safe(&pfds[0].fd);
    close_fd_safe(&pfds[1].fd);

    int status = 0;
    pid_t w;
    do {
        w = waitpid(pid, &status, 0);
    } while (w < 0 && errno == EINTR);

    if (io_err != 0) {
        pu_spawn_result_free(out);
        errno = io_err;
        return -1;
    }

    if (w < 0) {
        int saved = errno;
        pu_spawn_result_free(out);
        errno = saved;
        return -1;
    }

    if (WIFEXITED(status)) {
        out->exit_code = WEXITSTATUS(status);
        out->term_signal = 0;
    } else if (WIFSIGNALED(status)) {
        out->term_signal = WTERMSIG(status);
        out->exit_code = 128 + out->term_signal;
    }

    return 0;
}

/* ========================================================================= */
/* Filesystem                                                                */
/* ========================================================================= */

typedef struct {
    uint64_t block_size;
    uint64_t total_blocks;
    uint64_t free_blocks;
    uint64_t available_blocks;
    uint64_t total_bytes;
    uint64_t free_bytes;
    uint64_t available_bytes;
    uint64_t used_bytes;
    int32_t usage_percent;
} pu_statvfs_t;

int pu_statvfs(const char *path, pu_statvfs_t *out) {
    if (path == NULL || out == NULL) {
        errno = EINVAL;
        return -1;
    }

    struct statvfs vfs;
    if (statvfs(path, &vfs) != 0) {
        return -1;
    }

    uint64_t bsize = (vfs.f_frsize != 0) ? (uint64_t)vfs.f_frsize : (uint64_t)vfs.f_bsize;
    uint64_t total_blocks = (uint64_t)vfs.f_blocks;
    uint64_t free_blocks = (uint64_t)vfs.f_bfree;
    uint64_t avail_blocks = (uint64_t)vfs.f_bavail;
    uint64_t used_blocks = (total_blocks >= free_blocks) ? (total_blocks - free_blocks) : 0;

    out->block_size = bsize;
    out->total_blocks = total_blocks;
    out->free_blocks = free_blocks;
    out->available_blocks = avail_blocks;
    out->total_bytes = total_blocks * bsize;
    out->free_bytes = free_blocks * bsize;
    out->available_bytes = avail_blocks * bsize;
    out->used_bytes = used_blocks * bsize;

    uint64_t non_reserved_total = used_blocks + avail_blocks;
    if (non_reserved_total == 0) {
        out->usage_percent = 0;
    } else {
        double frac = (double)used_blocks / (double)non_reserved_total;
        int32_t pct = (int32_t)(frac * 100.0 + 0.5);
        if (pct < 0) pct = 0;
        if (pct > 100) pct = 100;
        out->usage_percent = pct;
    }

    return 0;
}

int pu_lookup_uid(const char *user, uint32_t *uid_out) {
    if (user == NULL || uid_out == NULL) {
        errno = EINVAL;
        return -1;
    }
    long bufsize = sysconf(_SC_GETPW_R_SIZE_MAX);
    if (bufsize <= 0) {
        bufsize = 16384;
    }
    char *buf = malloc((size_t)bufsize);
    if (buf == NULL) {
        return -1;
    }
    struct passwd pwd;
    struct passwd *res = NULL;
    int rc = getpwnam_r(user, &pwd, buf, (size_t)bufsize, &res);
    if (rc != 0) {
        free(buf);
        errno = rc;
        return -1;
    }
    if (res == NULL) {
        free(buf);
        errno = ENOENT;
        return -1;
    }
    *uid_out = (uint32_t)res->pw_uid;
    free(buf);
    return 0;
}

int pu_lookup_gid(const char *group, uint32_t *gid_out) {
    if (group == NULL || gid_out == NULL) {
        errno = EINVAL;
        return -1;
    }
    long bufsize = sysconf(_SC_GETGR_R_SIZE_MAX);
    if (bufsize <= 0) {
        bufsize = 16384;
    }
    char *buf = malloc((size_t)bufsize);
    if (buf == NULL) {
        return -1;
    }
    struct group grp;
    struct group *res = NULL;
    int rc = getgrnam_r(group, &grp, buf, (size_t)bufsize, &res);
    if (rc != 0) {
        free(buf);
        errno = rc;
        return -1;
    }
    if (res == NULL) {
        free(buf);
        errno = ENOENT;
        return -1;
    }
    *gid_out = (uint32_t)res->gr_gid;
    free(buf);
    return 0;
}

int pu_chown(const char *path, uint32_t uid, uint32_t gid) {
    if (path == NULL) {
        errno = EINVAL;
        return -1;
    }
    return chown(path, (uid_t)uid, (gid_t)gid);
}

/* ========================================================================= */
/* Network                                                                   */
/* ========================================================================= */

unsigned int pu_if_nametoindex(const char *ifname) {
    if (ifname == NULL) {
        errno = EINVAL;
        return 0;
    }
    return if_nametoindex(ifname);
}

typedef struct {
    char address[64];
    uint32_t prefix_len;
} pu_ip_addr_t;

static uint32_t popcount_u8(uint8_t b) {
    uint32_t c = 0;
    while (b != 0) {
        c += (b & 1u);
        b >>= 1;
    }
    return c;
}

int pu_get_ip_addresses(const char *iface, int is_ipv6, pu_ip_addr_t *out, int max_count) {
    if (iface == NULL || out == NULL || max_count <= 0) {
        errno = EINVAL;
        return -1;
    }

    struct ifaddrs *ifaddr = NULL;
    if (getifaddrs(&ifaddr) != 0) {
        return -1;
    }

    sa_family_t target_family = is_ipv6 ? AF_INET6 : AF_INET;
    int count = 0;
    int saw_interface = 0;

    for (struct ifaddrs *ifa = ifaddr; ifa != NULL; ifa = ifa->ifa_next) {
        if (ifa->ifa_name == NULL || strcmp(ifa->ifa_name, iface) != 0) {
            continue;
        }
        saw_interface = 1;

        if (ifa->ifa_addr == NULL || ifa->ifa_addr->sa_family != target_family) {
            continue;
        }
        if (count >= max_count) {
            break;
        }

        socklen_t salen = is_ipv6
            ? (socklen_t)sizeof(struct sockaddr_in6)
            : (socklen_t)sizeof(struct sockaddr_in);

        char host[NI_MAXHOST];
        int gni = getnameinfo(ifa->ifa_addr, salen, host, sizeof(host), NULL, 0, NI_NUMERICHOST);
        if (gni != 0) {
            continue;
        }

        if (is_ipv6) {
            char *pct = strchr(host, '%');
            if (pct != NULL) {
                *pct = '\0';
            }
        }

        uint32_t prefix = 0;
        if (ifa->ifa_netmask != NULL && ifa->ifa_netmask->sa_family == target_family) {
            if (!is_ipv6) {
                const uint8_t *bytes =
                    (const uint8_t *)&((const struct sockaddr_in *)ifa->ifa_netmask)->sin_addr.s_addr;
                for (int i = 0; i < 4; i++) {
                    prefix += popcount_u8(bytes[i]);
                }
            } else {
                const uint8_t *bytes =
                    ((const struct sockaddr_in6 *)ifa->ifa_netmask)->sin6_addr.s6_addr;
                for (int i = 0; i < 16; i++) {
                    prefix += popcount_u8(bytes[i]);
                }
            }
        }

        size_t copy_len = strnlen(host, sizeof(out[count].address) - 1);
        memcpy(out[count].address, host, copy_len);
        out[count].address[copy_len] = '\0';
        out[count].prefix_len = prefix;
        count++;
    }

    freeifaddrs(ifaddr);

    if (!saw_interface) {
        errno = ENODEV;
        return -1;
    }
    return count;
}

/* ========================================================================= */
/* Sockets                                                                   */
/* ========================================================================= */

int pu_socket_open(int domain_idx, int kind_idx, uint16_t protocol_host_order) {
    int domain = 0;
    int sock_type = 0;
    int proto = (int)protocol_host_order;

    switch (domain_idx) {
        case 0: domain = AF_UNIX; break;
        case 1: domain = AF_INET; break;
        case 2: domain = AF_INET6; break;
        case 3:
            domain = AF_PACKET;
            proto = (int)htons(protocol_host_order);
            break;
        default:
            errno = EINVAL;
            return -1;
    }

    switch (kind_idx) {
        case 0: sock_type = SOCK_STREAM; break;
        case 1: sock_type = SOCK_DGRAM; break;
        case 2: sock_type = SOCK_RAW; break;
        default:
            errno = EINVAL;
            return -1;
    }

    return socket(domain, sock_type | SOCK_CLOEXEC, proto);
}

int pu_socket_close(int fd) {
    if (fd < 0) {
        errno = EBADF;
        return -1;
    }
    return close(fd);
}

int pu_socket_bind_unix(int fd, const char *path) {
    if (path == NULL) {
        errno = EINVAL;
        return -1;
    }
    struct sockaddr_un addr;
    size_t path_len = strlen(path);
    if (path_len >= sizeof(addr.sun_path)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, path, path_len + 1);
    return bind(fd, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr));
}

int pu_socket_connect_unix(int fd, const char *path) {
    if (path == NULL) {
        errno = EINVAL;
        return -1;
    }
    struct sockaddr_un addr;
    size_t path_len = strlen(path);
    if (path_len >= sizeof(addr.sun_path)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, path, path_len + 1);
    return connect(fd, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr));
}

int pu_socket_bind_packet(int fd, int ifindex, uint16_t ether_type_host_order) {
    struct sockaddr_ll addr;
    memset(&addr, 0, sizeof(addr));
    addr.sll_family = AF_PACKET;
    addr.sll_protocol = htons(ether_type_host_order);
    addr.sll_ifindex = ifindex;
    return bind(fd, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr));
}

int pu_socket_listen(int fd, int backlog) {
    return listen(fd, backlog);
}

int pu_socket_accept(int fd) {
    return accept4(fd, NULL, NULL, SOCK_CLOEXEC);
}

int pu_socket_shutdown(int fd, int mode_idx) {
    int how = SHUT_RDWR;
    switch (mode_idx) {
        case 0: how = SHUT_RD; break;
        case 1: how = SHUT_WR; break;
        case 2: how = SHUT_RDWR; break;
        default:
            errno = EINVAL;
            return -1;
    }
    return shutdown(fd, how);
}

int pu_socket_set_timeout(int fd, int is_send, int64_t sec, int64_t usec) {
    struct timeval tv;
    tv.tv_sec = (time_t)sec;
    tv.tv_usec = (suseconds_t)usec;
    int opt = (is_send != 0) ? SO_SNDTIMEO : SO_RCVTIMEO;
    return setsockopt(fd, SOL_SOCKET, opt, &tv, (socklen_t)sizeof(tv));
}

int pu_socket_set_timestamp_ns(int fd, int enabled) {
    int val = (enabled != 0) ? 1 : 0;
    return setsockopt(fd, SOL_SOCKET, SO_TIMESTAMPNS, &val, (socklen_t)sizeof(val));
}

int64_t pu_socket_send(int fd, const void *buf, size_t len, int flags) {
    ssize_t rc = send(fd, buf, len, flags | MSG_NOSIGNAL);
    return (int64_t)rc;
}

int64_t pu_socket_recv(int fd, void *buf, size_t len, int flags) {
    ssize_t rc = recv(fd, buf, len, flags);
    return (int64_t)rc;
}

int64_t pu_socket_recvmsg_timestamp(
    int fd,
    void *buf,
    size_t len,
    int64_t *tv_sec,
    int64_t *tv_nsec,
    int *has_timestamp
) {
    if (has_timestamp != NULL) {
        *has_timestamp = 0;
    }
    if (tv_sec != NULL) {
        *tv_sec = 0;
    }
    if (tv_nsec != NULL) {
        *tv_nsec = 0;
    }

    union {
        char buf[CMSG_SPACE(sizeof(struct timespec))];
        struct cmsghdr align;
    } control;
    memset(&control, 0, sizeof(control));

    struct iovec iov;
    iov.iov_base = buf;
    iov.iov_len = len;

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.buf;
    msg.msg_controllen = sizeof(control.buf);

    ssize_t rc = recvmsg(fd, &msg, 0);
    if (rc < 0) {
        return (int64_t)rc;
    }

    for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
         cmsg != NULL;
         cmsg = CMSG_NXTHDR(&msg, cmsg)) {
        if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SO_TIMESTAMPNS) {
            if (cmsg->cmsg_len >= CMSG_LEN(sizeof(struct timespec))) {
                struct timespec ts;
                memcpy(&ts, CMSG_DATA(cmsg), sizeof(ts));
                if (tv_sec != NULL) {
                    *tv_sec = (int64_t)ts.tv_sec;
                }
                if (tv_nsec != NULL) {
                    *tv_nsec = (int64_t)ts.tv_nsec;
                }
                if (has_timestamp != NULL) {
                    *has_timestamp = 1;
                }
                break;
            }
        }
    }

    return (int64_t)rc;
}

/* ========================================================================= */
/* Inotify                                                                   */
/* ========================================================================= */

#define PU_IN_MODIFY      (1u << 0)
#define PU_IN_CREATE      (1u << 1)
#define PU_IN_DELETE      (1u << 2)
#define PU_IN_CLOSE_WRITE (1u << 3)
#define PU_IN_MOVED_FROM  (1u << 4)
#define PU_IN_MOVED_TO    (1u << 5)
#define PU_IN_ATTRIB      (1u << 6)
#define PU_IN_DELETE_SELF (1u << 7)
#define PU_IN_MOVE_SELF   (1u << 8)

typedef struct {
    int fd;
    size_t len;
    size_t pos;
    alignas(struct inotify_event) char buf[8192];
} pu_inotify_t;

static uint32_t to_linux_inotify_mask(uint32_t portable) {
    uint32_t m = 0;
    if (portable & PU_IN_MODIFY)      m |= IN_MODIFY;
    if (portable & PU_IN_CREATE)      m |= IN_CREATE;
    if (portable & PU_IN_DELETE)      m |= IN_DELETE;
    if (portable & PU_IN_CLOSE_WRITE) m |= IN_CLOSE_WRITE;
    if (portable & PU_IN_MOVED_FROM)  m |= IN_MOVED_FROM;
    if (portable & PU_IN_MOVED_TO)    m |= IN_MOVED_TO;
    if (portable & PU_IN_ATTRIB)      m |= IN_ATTRIB;
    if (portable & PU_IN_DELETE_SELF) m |= IN_DELETE_SELF;
    if (portable & PU_IN_MOVE_SELF)   m |= IN_MOVE_SELF;
    return m;
}

static uint32_t from_linux_inotify_mask(uint32_t linux_mask) {
    uint32_t p = 0;
    if (linux_mask & IN_MODIFY)      p |= PU_IN_MODIFY;
    if (linux_mask & IN_CREATE)      p |= PU_IN_CREATE;
    if (linux_mask & IN_DELETE)      p |= PU_IN_DELETE;
    if (linux_mask & IN_CLOSE_WRITE) p |= PU_IN_CLOSE_WRITE;
    if (linux_mask & IN_MOVED_FROM)  p |= PU_IN_MOVED_FROM;
    if (linux_mask & IN_MOVED_TO)    p |= PU_IN_MOVED_TO;
    if (linux_mask & IN_ATTRIB)      p |= PU_IN_ATTRIB;
    if (linux_mask & IN_DELETE_SELF) p |= PU_IN_DELETE_SELF;
    if (linux_mask & IN_MOVE_SELF)   p |= PU_IN_MOVE_SELF;
    return p;
}

pu_inotify_t *pu_inotify_create(void) {
    int fd = inotify_init1(IN_CLOEXEC | IN_NONBLOCK);
    if (fd < 0) {
        return NULL;
    }
    pu_inotify_t *inst = calloc(1, sizeof(*inst));
    if (inst == NULL) {
        int saved = errno;
        close(fd);
        errno = saved;
        return NULL;
    }
    inst->fd = fd;
    return inst;
}

int pu_inotify_destroy(pu_inotify_t *inst) {
    if (inst == NULL) {
        return 0;
    }
    int rc = 0;
    if (inst->fd >= 0) {
        rc = close(inst->fd);
        inst->fd = -1;
    }
    free(inst);
    return rc;
}

int pu_inotify_add_watch(pu_inotify_t *inst, const char *path, uint32_t portable_mask) {
    if (inst == NULL || inst->fd < 0 || path == NULL) {
        errno = EINVAL;
        return -1;
    }
    return inotify_add_watch(inst->fd, path, to_linux_inotify_mask(portable_mask));
}

int pu_inotify_rm_watch(pu_inotify_t *inst, int wd) {
    if (inst == NULL || inst->fd < 0) {
        errno = EINVAL;
        return -1;
    }
    return inotify_rm_watch(inst->fd, wd);
}

int pu_inotify_poll(pu_inotify_t *inst, int timeout_ms) {
    if (inst == NULL || inst->fd < 0) {
        errno = EINVAL;
        return -1;
    }
    if (inst->pos < inst->len) {
        return 1;
    }
    struct pollfd pfd;
    pfd.fd = inst->fd;
    pfd.events = POLLIN;
    pfd.revents = 0;

    for (;;) {
        int rc = poll(&pfd, 1, timeout_ms);
        if (rc < 0 && errno == EINTR) {
            continue;
        }
        return rc;
    }
}

int pu_inotify_next_event(
    pu_inotify_t *inst,
    int *wd,
    uint32_t *portable_mask,
    uint32_t *cookie,
    int *is_dir,
    char *name_buf,
    size_t name_buf_len
) {
    if (inst == NULL || inst->fd < 0 || wd == NULL || portable_mask == NULL ||
        cookie == NULL || is_dir == NULL || name_buf == NULL || name_buf_len == 0) {
        errno = EINVAL;
        return -1;
    }

    if (inst->pos >= inst->len) {
        inst->pos = 0;
        inst->len = 0;
        ssize_t n = read(inst->fd, inst->buf, sizeof(inst->buf));
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return 0;
            }
            return -1;
        }
        if (n == 0) {
            return 0;
        }
        inst->len = (size_t)n;
    }

    if (inst->len - inst->pos < sizeof(struct inotify_event)) {
        inst->pos = 0;
        inst->len = 0;
        errno = EIO;
        return -1;
    }

    struct inotify_event ev;
    memcpy(&ev, inst->buf + inst->pos, sizeof(ev));

    *wd = ev.wd;
    *portable_mask = from_linux_inotify_mask(ev.mask);
    *cookie = ev.cookie;
    *is_dir = (ev.mask & IN_ISDIR) ? 1 : 0;

    name_buf[0] = '\0';
    size_t name_offset = inst->pos + sizeof(ev);
    if (ev.len > 0 && name_offset + ev.len <= inst->len) {
        const char *ev_name = inst->buf + name_offset;
        size_t max_copy = strnlen(ev_name, ev.len);
        if (max_copy >= name_buf_len) {
            max_copy = name_buf_len - 1;
        }
        memcpy(name_buf, ev_name, max_copy);
        name_buf[max_copy] = '\0';
    }

    inst->pos += sizeof(ev) + ev.len;
    return 1;
}

/* ========================================================================= */
/* System Information                                                        */
/* ========================================================================= */

typedef struct {
    int64_t uptime;
    uint64_t loads[3];
    uint64_t totalram;
    uint64_t freeram;
    uint64_t sharedram;
    uint64_t bufferram;
    uint64_t totalswap;
    uint64_t freeswap;
    uint32_t procs;
    uint64_t totalhigh;
    uint64_t freehigh;
    uint32_t mem_unit;
    uint32_t load_shift;
} pu_sysinfo_t;

int pu_sysinfo(pu_sysinfo_t *out) {
    if (out == NULL) {
        errno = EINVAL;
        return -1;
    }
    struct sysinfo info;
    if (sysinfo(&info) != 0) {
        return -1;
    }
    out->uptime = (int64_t)info.uptime;
    out->loads[0] = (uint64_t)info.loads[0];
    out->loads[1] = (uint64_t)info.loads[1];
    out->loads[2] = (uint64_t)info.loads[2];
    out->totalram = (uint64_t)info.totalram;
    out->freeram = (uint64_t)info.freeram;
    out->sharedram = (uint64_t)info.sharedram;
    out->bufferram = (uint64_t)info.bufferram;
    out->totalswap = (uint64_t)info.totalswap;
    out->freeswap = (uint64_t)info.freeswap;
    out->procs = (uint32_t)info.procs;
    out->totalhigh = (uint64_t)info.totalhigh;
    out->freehigh = (uint64_t)info.freehigh;
    out->mem_unit = (uint32_t)info.mem_unit;
    out->load_shift = (uint32_t)SI_LOAD_SHIFT;
    return 0;
}

/* ========================================================================= */
/* Power / Reboot (optional low-level wrapper, unused if systemctl/reboot)   */
/* ========================================================================= */

int pu_reboot_cmd(int poweroff) {
    sync();
    return reboot(poweroff ? RB_POWER_OFF : RB_AUTOBOOT);
}
