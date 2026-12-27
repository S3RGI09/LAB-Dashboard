/*
 * LAB agent: reports telemetry to a LAB Control Center server and runs a
 * fixed set of read-only checks. It never executes commands sent by the server.
 * See server/protocol.go for the wire protocol.
 */
#define _GNU_SOURCE 1
#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <mntent.h>
#include <net/if.h>
#include <netdb.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "sha256.h"

#define VERSION "1.0.0"
#define DISCOVERY_PORT 39001
#define DEFAULT_PORT "9000"
#define HEARTBEAT_MS 5000
#define SERVER_SILENCE_MS 20000
#define CHECK_TIMEOUT_MS 45000
#define OUTPUT_CAP 16384
#define FRAME_CAP (OUTPUT_CAP * 6 + 1024) /* worst-case JSON escaping */
#define MAX_DISKS 16
#define MAX_PROCS 4096

static volatile sig_atomic_t running = 1;
static void on_signal(int sig) { (void)sig; running = 0; }

/* ---- helpers ---- */

typedef struct { char *data; size_t cap, len; int overflow; } Buf;

static void put(Buf *b, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void put(Buf *b, const char *fmt, ...) {
    if (b->overflow) return;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(b->data + b->len, b->cap - b->len, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= b->cap - b->len) { b->overflow = 1; b->data[b->len] = '\0'; return; }
    b->len += (size_t)n;
}

static void put_json(Buf *b, const char *s) {
    put(b, "\"");
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') put(b, "\\%c", c);
        else if (c < 32) put(b, "\\u%04x", c);
        else put(b, "%c", c);
    }
    put(b, "\"");
}

static long long now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_BOOTTIME, &t);
    return (long long)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static void sleep_ms(long ms) {
    struct timespec t = {ms / 1000, (ms % 1000) * 1000000L};
    if (running) nanosleep(&t, NULL); /* a signal ends the wait early */
}

static int read_file(const char *path, char *out, size_t cap) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, out, cap - 1);
    close(fd);
    if (n <= 0) return -1;
    out[n] = '\0';
    out[strcspn(out, "\r\n")] = '\0';
    return 0;
}

static int random_hex(char *out, size_t bytes) {
    unsigned char b[32];
    if (bytes > sizeof(b)) return -1;
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, b, bytes);
    close(fd);
    if (n != (ssize_t)bytes) return -1;
    for (size_t i = 0; i < bytes; i++) snprintf(out + 2 * i, 3, "%02x", b[i]);
    return 0;
}

static int all_digits(const char *s) {
    if (!*s) return 0;
    for (; *s; s++) if (!isdigit((unsigned char)*s)) return 0;
    return 1;
}

/* ---- identity ---- */

static int valid_id(const char *s) {
    size_t n = strlen(s);
    if (n < 8 || n > 64) return 0;
    for (; *s; s++) if (!isalnum((unsigned char)*s) && *s != '-') return 0;
    return 1;
}

static int load_or_create_id(char *out, size_t cap) {
    char dir[512], path[600], tmp[640];
    const char *state = getenv("LAB_STATE_DIR"), *home = getenv("HOME");
    if (state && *state) {
        if (snprintf(dir, sizeof(dir), "%s", state) >= (int)sizeof(dir)) return -1;
    } else {
        if (!home || !*home) return -1;
        if (snprintf(dir, sizeof(dir), "%s/.config", home) >= (int)sizeof(dir)) return -1;
        if (mkdir(dir, 0700) < 0 && errno != EEXIST) return -1;
        if (snprintf(dir, sizeof(dir), "%s/.config/lab-control-center", home) >= (int)sizeof(dir)) return -1;
    }
    if (mkdir(dir, 0700) < 0 && errno != EEXIST) return -1;
    snprintf(path, sizeof(path), "%s/agent-id", dir);
    if (read_file(path, out, cap) == 0 && valid_id(out)) return 0;
    char h[33];
    if (random_hex(h, 16) != 0) return -1;
    snprintf(out, cap, "%.8s-%.4s-%.4s-%.4s-%.12s", h, h + 8, h + 12, h + 16, h + 20);
    /* Write then rename, so a crash never leaves a half-written identity. */
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    size_t len = strlen(out);
    int ok = write(fd, out, len) == (ssize_t)len && fsync(fd) == 0;
    close(fd);
    if (!ok || rename(tmp, path) != 0) { unlink(tmp); return -1; }
    return 0;
}

/* ---- telemetry ---- */

typedef struct { char mount[256]; unsigned long long total, used; } DiskInfo;

static int disk_usage(const char *mount, DiskInfo *d) {
    struct statvfs v;
    if (statvfs(mount, &v) != 0 || v.f_blocks == 0) return -1;
    /* Same arithmetic as df: space reserved for root is not usable. */
    unsigned long long used = (unsigned long long)(v.f_blocks - v.f_bfree) * v.f_frsize;
    unsigned long long avail = (unsigned long long)v.f_bavail * v.f_frsize;
    snprintf(d->mount, sizeof(d->mount), "%s", mount);
    d->total = (used + avail) >> 20;
    d->used = used >> 20;
    return d->total ? 0 : -1;
}

/* Lists "/" first, then every other writable local block device once. */
static int list_disks(DiskInfo *out, int max) {
    int n = 0;
    static char seen[MAX_DISKS * 2][256];
    int nseen = 0;
    if (disk_usage("/", &out[0]) == 0) n = 1;
    FILE *f = setmntent("/proc/self/mounts", "r");
    if (!f) return n;
    struct mntent *m;
    for (int pass = 0; pass < 2; pass++) { /* pass 0 only records the root device */
        while ((m = getmntent(f))) {
            int is_root = strcmp(m->mnt_dir, "/") == 0;
            if (is_root != (pass == 0) || strncmp(m->mnt_fsname, "/dev/", 5) != 0) continue;
            if (!is_root && (strncmp(m->mnt_fsname, "/dev/loop", 9) == 0 || hasmntopt(m, "ro"))) continue;
            int dup = 0;
            for (int i = 0; i < nseen; i++) dup |= strcmp(seen[i], m->mnt_fsname) == 0;
            if (dup || nseen >= MAX_DISKS * 2) continue;
            snprintf(seen[nseen++], sizeof(seen[0]), "%s", m->mnt_fsname);
            if (!is_root && n < max && disk_usage(m->mnt_dir, &out[n]) == 0) n++;
        }
        rewind(f);
    }
    endmntent(f);
    return n;
}

static double cpu_percent(void) {
    static unsigned long long prev_total, prev_idle;
    char line[512];
    unsigned long long v[8] = {0}, total = 0;
    if (read_file("/proc/stat", line, sizeof(line)) != 0) return 0;
    if (sscanf(line, "cpu %llu %llu %llu %llu %llu %llu %llu %llu", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6], &v[7]) < 4) return 0;
    for (int i = 0; i < 8; i++) total += v[i];
    unsigned long long idle = v[3] + v[4];
    double pct = 0;
    if (total > prev_total && idle >= prev_idle) /* the first reading is the average since boot */
        pct = 100.0 * (1.0 - (double)(idle - prev_idle) / (double)(total - prev_total));
    prev_total = total;
    prev_idle = idle;
    return pct < 0 ? 0 : pct;
}

static void memory_mib(unsigned long long *total, unsigned long long *avail) {
    char line[256];
    *total = *avail = 0;
    FILE *f = fopen("/proc/meminfo", "re");
    if (!f) return;
    while (fgets(line, sizeof(line), f))
        if (sscanf(line, "MemTotal: %llu kB", total) != 1) (void)!sscanf(line, "MemAvailable: %llu kB", avail);
    fclose(f);
    *total /= 1024;
    *avail /= 1024;
}

/* Physical interfaces only, so bridges and containers are not counted twice.
 * Falls back to everything but loopback when there are none (containers). */
static void network_bytes(unsigned long long *rx, unsigned long long *tx) {
    char line[512], path[128];
    unsigned long long all_rx = 0, all_tx = 0;
    int physical = 0;
    *rx = *tx = 0;
    FILE *f = fopen("/proc/net/dev", "re");
    if (!f) return;
    while (fgets(line, sizeof(line), f)) {
        char *colon = strrchr(line, ':'), *name = line;
        if (!colon) continue;
        *colon = '\0';
        while (*name == ' ') name++;
        unsigned long long r, t;
        if (strcmp(name, "lo") == 0 || strlen(name) > IFNAMSIZ) continue;
        if (sscanf(colon + 1, "%llu %*u %*u %*u %*u %*u %*u %*u %llu", &r, &t) != 2) continue;
        all_rx += r;
        all_tx += t;
        snprintf(path, sizeof(path), "/sys/class/net/%.*s/device", IFNAMSIZ, name);
        if (access(path, F_OK) == 0) { physical = 1; *rx += r; *tx += t; }
    }
    fclose(f);
    if (!physical) { *rx = all_rx; *tx = all_tx; }
}

static double hottest(const char *dir, const char *prefix, const char *suffix) {
    double best = -1;
    DIR *d = opendir(dir);
    if (!d) return best;
    struct dirent *e;
    while ((e = readdir(d))) {
        char path[640], v[32];
        size_t n = strlen(e->d_name), s = strlen(suffix);
        if (strncmp(e->d_name, prefix, strlen(prefix)) != 0) continue;
        if (*suffix == '/') snprintf(path, sizeof(path), "%s/%s%s", dir, e->d_name, suffix);
        else if (n > s && strcmp(e->d_name + n - s, suffix) == 0) snprintf(path, sizeof(path), "%s/%s", dir, e->d_name);
        else continue;
        if (read_file(path, v, sizeof(v)) != 0) continue;
        double t = atof(v) / 1000.0;
        if (t > 0 && t < 150 && t > best) best = t;
    }
    closedir(d);
    return best;
}

/* CPU temperature in Celsius, or -1 when there is no sensor. */
static double temperature(void) {
    static const char *chips[] = {"coretemp", "k10temp", "zenpower", "cpu_thermal"};
    double best = -1;
    for (int i = 0; i < 32; i++) {
        char dir[64], path[80], name[64];
        snprintf(dir, sizeof(dir), "/sys/class/hwmon/hwmon%d", i);
        snprintf(path, sizeof(path), "%s/name", dir);
        if (read_file(path, name, sizeof(name)) != 0) continue;
        for (size_t k = 0; k < sizeof(chips) / sizeof(*chips); k++) {
            if (strcmp(name, chips[k]) != 0) continue;
            double t = hottest(dir, "temp", "_input");
            if (t > best) best = t;
        }
    }
    return best >= 0 ? best : hottest("/sys/class/thermal", "thermal_zone", "/temp");
}

static void build_heartbeat(Buf *b) {
    unsigned long long mt, ma, rx, tx;
    double load = 0, up = 0;
    char line[128];
    static DiskInfo disks[MAX_DISKS];
    int n = list_disks(disks, MAX_DISKS);
    memory_mib(&mt, &ma);
    network_bytes(&rx, &tx);
    if (read_file("/proc/loadavg", line, sizeof(line)) == 0) load = atof(line);
    if (read_file("/proc/uptime", line, sizeof(line)) == 0) up = atof(line);
    put(b, "{\"type\":\"HEARTBEAT\",\"cpu\":%.2f,\"cores\":%ld,\"load1\":%.2f,\"mem_total\":%llu,\"mem_used\":%llu,"
           "\"net_rx\":%llu,\"net_tx\":%llu,\"uptime\":%.0f,\"disk_total\":%llu,\"disk_used\":%llu,\"disks\":[",
        cpu_percent(), sysconf(_SC_NPROCESSORS_ONLN), load, mt, mt > ma ? mt - ma : 0, rx, tx, up,
        n ? disks[0].total : 0, n ? disks[0].used : 0);
    for (int i = 0; i < n; i++) {
        put(b, "%s{\"mount\":", i ? "," : "");
        put_json(b, disks[i].mount);
        put(b, ",\"total\":%llu,\"used\":%llu}", disks[i].total, disks[i].used);
    }
    put(b, "]");
    double t = temperature();
    if (t >= 0) put(b, ",\"temp\":%.1f", t);
    put(b, "}");
}

/* ---- checks: each runs in a child process and prints to stdout ---- */

static void check_status(void) {
    struct utsname u;
    char line[256], os[200] = "";
    double up = 0, l1 = 0, l5 = 0, l15 = 0;
    if (uname(&u) == 0) printf("Host  %s\nKernel  %s %s\nArchitecture  %s\n", u.nodename, u.sysname, u.release, u.machine);
    FILE *f = fopen("/etc/os-release", "re");
    if (f) {
        while (fgets(line, sizeof(line), f)) if (sscanf(line, "PRETTY_NAME=\"%199[^\"]\"", os) == 1) break;
        fclose(f);
    }
    if (*os) printf("System  %s\n", os);
    if (read_file("/proc/uptime", line, sizeof(line)) == 0) {
        up = atof(line);
        printf("Uptime  %dd %dh %dm\n", (int)(up / 86400), (int)(up / 3600) % 24, (int)(up / 60) % 60);
    }
    if (read_file("/proc/loadavg", line, sizeof(line)) == 0 && sscanf(line, "%lf %lf %lf", &l1, &l5, &l15) == 3)
        printf("Load average  %.2f  %.2f  %.2f  (%ld cores)\n", l1, l5, l15, sysconf(_SC_NPROCESSORS_ONLN));
    double t = temperature();
    if (t >= 0) printf("CPU temperature  %.1f C\n", t);
    if (access("/var/run/reboot-required", F_OK) == 0) printf("Reboot  Required by installed updates\n");
}

static void check_memory(void) {
    static const char *keys[] = {"MemTotal", "MemAvailable", "Buffers", "Cached", "Shmem", "SwapTotal", "SwapFree", "Dirty"};
    char line[256], key[64];
    unsigned long long kb;
    FILE *f = fopen("/proc/meminfo", "re");
    if (!f) exit(1);
    while (fgets(line, sizeof(line), f))
        if (sscanf(line, "%63[^:]: %llu", key, &kb) == 2)
            for (size_t i = 0; i < sizeof(keys) / sizeof(*keys); i++)
                if (strcmp(key, keys[i]) == 0) printf("%s  %.1f MiB\n", key, (double)kb / 1024);
    fclose(f);
}

static void check_disk(void) {
    static DiskInfo d[MAX_DISKS];
    int n = list_disks(d, MAX_DISKS);
    for (int i = 0; i < n; i++)
        printf("%s  %.0f%% used  %.1f GiB free of %.1f GiB\n", d[i].mount, 100.0 * (double)d[i].used / (double)d[i].total,
               (double)(d[i].total - d[i].used) / 1024, (double)d[i].total / 1024);
}

typedef struct { int pid; char name[64]; unsigned long long ticks, start; double cpu, mib; } Proc;

static int scan_procs(Proc *out, int max) {
    int n = 0;
    long page = sysconf(_SC_PAGESIZE);
    DIR *d = opendir("/proc");
    if (!d) return 0;
    struct dirent *e;
    while (n < max && (e = readdir(d))) {
        char path[300], line[1024];
        if (!all_digits(e->d_name)) continue;
        snprintf(path, sizeof(path), "/proc/%s/stat", e->d_name);
        if (read_file(path, line, sizeof(line)) != 0) continue;
        char *open_p = strchr(line, '('), *close_p = strrchr(line, ')'); /* names may contain spaces */
        if (!open_p || !close_p || close_p < open_p) continue;
        unsigned long long ut, st, start;
        long rss;
        if (sscanf(close_p + 1, " %*c %*d %*d %*d %*d %*d %*u %*u %*u %*u %*u %llu %llu %*d %*d %*d %*d %*d %*d %llu %*u %ld", &ut, &st, &start, &rss) != 4) continue;
        Proc *p = &out[n++];
        p->pid = atoi(e->d_name);
        snprintf(p->name, sizeof(p->name), "%.*s", (int)(close_p - open_p - 1), open_p + 1);
        p->ticks = ut + st;
        p->start = start;
        p->cpu = 0;
        p->mib = (double)rss * (double)page / 1048576.0;
    }
    closedir(d);
    return n;
}

static int by_usage(const void *a, const void *b) {
    const Proc *x = a, *y = b;
    if ((int)(x->cpu * 10) != (int)(y->cpu * 10)) return x->cpu < y->cpu ? 1 : -1;
    return x->mib < y->mib ? 1 : x->mib > y->mib ? -1 : 0;
}

static void check_processes(void) {
    static Proc before[MAX_PROCS], after[MAX_PROCS];
    int nb = scan_procs(before, MAX_PROCS);
    long long t0 = now_ms();
    struct timespec second = {1, 0};
    nanosleep(&second, NULL);
    int na = scan_procs(after, MAX_PROCS);
    double sec = (double)(now_ms() - t0) / 1000.0, hz = (double)sysconf(_SC_CLK_TCK);
    for (int i = 0; i < na; i++)
        for (int k = 0; k < nb; k++)
            if (after[i].pid == before[k].pid && after[i].start == before[k].start && after[i].ticks >= before[k].ticks)
                after[i].cpu = 100.0 * (double)(after[i].ticks - before[k].ticks) / hz / sec;
    qsort(after, (size_t)na, sizeof(Proc), by_usage);
    printf("%d processes  Busiest first; 100%% is one full core\n", na);
    for (int i = 0; i < na && i < 20; i++)
        printf("%s  PID %d  CPU %.1f%%  %.0f MiB\n", after[i].name, after[i].pid, after[i].cpu, after[i].mib);
}

static void check_ports(void) {
    static const char *files[] = {"/proc/net/tcp", "/proc/net/tcp6", "/proc/net/udp", "/proc/net/udp6"};
    for (int i = 0; i < 4; i++) {
        char line[512];
        FILE *f = fopen(files[i], "re");
        if (!f) continue;
        while (fgets(line, sizeof(line), f)) {
            char addr[40];
            unsigned port, state;
            if (sscanf(line, " %*d: %39[0-9A-Fa-f]:%x %*[0-9A-Fa-f]:%*x %x", addr, &port, &state) != 3) continue;
            if (!port || state != (i < 2 ? 0x0Au : 0x07u)) continue; /* listening TCP, unconnected UDP */
            size_t n = strlen(addr);
            /* The kernel prints each 32-bit word in host (little-endian) order. */
            int local = n == 8 ? strcmp(addr + 6, "7F") == 0
                               : strcmp(addr, "00000000000000000000000001000000") == 0 ||
                                 (strncmp(addr, "0000000000000000FFFF0000", 24) == 0 && strcmp(addr + 30, "7F") == 0);
            printf("%s port %u %s\n", i < 2 ? "TCP" : "UDP", port, local ? "LOCAL" : "NETWORK");
        }
        fclose(f);
    }
}

static void check_services(void) {
    FILE *p = popen("systemctl list-units --type=service --state=failed,running --no-legend --plain --no-pager 2>/dev/null", "re");
    char line[1024], unit[256], active[32], sub[32];
    int n = 0;
    static char ok[256][300];
    int nok = 0;
    if (p) {
        while (fgets(line, sizeof(line), p)) {
            if (sscanf(line, "%255s %*s %31s %31s", unit, active, sub) != 3) continue;
            n++;
            if (strcmp(active, "failed") == 0) printf("%s  FAILED\n", unit); /* failures first */
            else if (nok < 256) snprintf(ok[nok++], sizeof(ok[0]), "%s  %s", unit, sub);
        }
        pclose(p);
    }
    for (int i = 0; i < nok; i++) puts(ok[i]);
    if (!n) { puts("This system does not use systemd, so services cannot be listed."); exit(1); }
}

static void check_network(void) {
    struct ifaddrs *ifs = NULL;
    char line[256], ip[INET6_ADDRSTRLEN];
    if (getifaddrs(&ifs) == 0) {
        for (struct ifaddrs *i = ifs; i; i = i->ifa_next) {
            if (!i->ifa_addr) continue;
            const void *a;
            if (i->ifa_addr->sa_family == AF_INET) a = &((struct sockaddr_in *)(void *)i->ifa_addr)->sin_addr;
            else if (i->ifa_addr->sa_family == AF_INET6) a = &((struct sockaddr_in6 *)(void *)i->ifa_addr)->sin6_addr;
            else continue;
            if (inet_ntop(i->ifa_addr->sa_family, a, ip, sizeof(ip)))
                printf("%s  %s  %s\n", i->ifa_name, ip, (i->ifa_flags & IFF_RUNNING) ? "UP" : "DOWN");
        }
        freeifaddrs(ifs);
    }
    FILE *f = fopen("/proc/net/route", "re");
    if (f) {
        while (fgets(line, sizeof(line), f)) {
            char iface[64];
            unsigned dest, gw, flags;
            if (sscanf(line, "%63s %x %x %x", iface, &dest, &gw, &flags) != 4 || dest || !(flags & 2)) continue;
            struct in_addr a = {.s_addr = gw};
            printf("Default gateway  %s  %s\n", inet_ntop(AF_INET, &a, ip, sizeof(ip)), iface);
        }
        fclose(f);
    }
    f = fopen("/etc/resolv.conf", "re");
    if (f) {
        char dns[128];
        while (fgets(line, sizeof(line), f)) if (sscanf(line, "nameserver %127s", dns) == 1) printf("DNS server  %s\n", dns);
        fclose(f);
    }
}

static void check_neighbors(void) {
    char line[256], ip[64], hw[64], dev[64];
    unsigned flags;
    int n = 0;
    FILE *f = fopen("/proc/net/arp", "re");
    if (!f) exit(1);
    while (fgets(line, sizeof(line), f))
        if (sscanf(line, "%63s 0x%*x 0x%x %63s %*s %63s", ip, &flags, hw, dev) == 4 && flags) { printf("%s  %s  %s\n", ip, hw, dev); n++; }
    fclose(f);
    if (!n) puts("No neighbors in the ARP cache.");
}

static int valid_target(const char *s) {
    size_t n = strlen(s);
    if (!n || n > 253 || !isalnum((unsigned char)s[0])) return 0;
    for (; *s; s++) if (!isalnum((unsigned char)*s) && !strchr(".-_", *s)) return 0;
    return 1;
}

static void check_network_tool(const char *tool, const char *target) {
    struct addrinfo hints = {.ai_family = AF_INET}, *res = NULL;
    char ip[INET_ADDRSTRLEN];
    if (!valid_target(target)) { puts("Enter a valid hostname or IPv4 address."); exit(1); }
    int rc = getaddrinfo(target, NULL, &hints, &res);
    if (rc != 0) { printf("Could not resolve %s: %s\n", target, gai_strerror(rc)); exit(1); }
    inet_ntop(AF_INET, &((struct sockaddr_in *)(void *)res->ai_addr)->sin_addr, ip, sizeof(ip));
    freeaddrinfo(res);
    printf("TARGET  %s (%s)\n", target, ip);
    fflush(stdout);
    /* No shell involved: the target is a single argument. */
    if (strcmp(tool, "ping") == 0) execlp("ping", "ping", "-n", "-c", "4", "-W", "2", "--", ip, (char *)NULL);
    else execlp("traceroute", "traceroute", "-n", "-m", "12", "-w", "1", "-q", "1", "--", ip, (char *)NULL);
    printf("%s is not installed on this device.\n", tool);
    exit(1);
}

static void run_check(const char *action, const char *target) {
    static const struct { const char *name; void (*run)(void); } checks[] = {
        {"status", check_status}, {"memory", check_memory}, {"disk", check_disk}, {"processes", check_processes},
        {"ports", check_ports}, {"services", check_services}, {"network", check_network}, {"neighbors", check_neighbors}};
    if (strcmp(action, "ping") == 0 || strcmp(action, "traceroute") == 0) check_network_tool(action, target);
    for (size_t i = 0; i < sizeof(checks) / sizeof(*checks); i++)
        if (strcmp(action, checks[i].name) == 0) { checks[i].run(); exit(0); }
    puts("This agent does not support that check. Update the agent.");
    exit(1);
}

typedef struct { pid_t pid; int fd; long long deadline; char request[64], action[32]; char out[OUTPUT_CAP]; size_t len; } Job;

static int job_start(Job *j, const char *action, const char *target) {
    int p[2];
    if (pipe2(p, O_CLOEXEC) != 0) return -1;
    fflush(NULL);
    pid_t pid = fork();
    if (pid < 0) { close(p[0]); close(p[1]); return -1; }
    if (pid == 0) {
        setpgid(0, 0);
        signal(SIGINT, SIG_DFL); signal(SIGTERM, SIG_DFL); signal(SIGPIPE, SIG_DFL);
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        int null = open("/dev/null", O_RDONLY | O_CLOEXEC);
        if (null >= 0) dup2(null, 0);
        if (dup2(p[1], 1) < 0 || dup2(p[1], 2) < 0) _exit(1);
        unsetenv("LAB_SHARED_TOKEN");
        run_check(action, target);
        _exit(1);
    }
    setpgid(pid, pid);
    close(p[1]);
    fcntl(p[0], F_SETFL, O_NONBLOCK);
    j->pid = pid;
    j->fd = p[0];
    j->len = 0;
    j->deadline = now_ms() + CHECK_TIMEOUT_MS;
    snprintf(j->action, sizeof(j->action), "%s", action);
    return 0;
}

/* Collects output. Returns 1 when the check has finished. */
static int job_read(Job *j) {
    char drop[1024];
    for (;;) {
        size_t room = sizeof(j->out) - 1 - j->len;
        ssize_t n = read(j->fd, room ? j->out + j->len : drop, room ? room : sizeof(drop));
        if (n > 0) { if (room) j->len += (size_t)n; continue; }
        if (n < 0 && errno == EINTR) continue;
        return !(n < 0 && errno == EAGAIN);
    }
}

/* Reaps the child, killing it if it is still running after grace_ms. Tools may
 * close stdout slightly before they exit. Returns 1 on failure. */
static int job_finish(Job *j, int grace_ms) {
    int status = 0;
    for (; grace_ms > 0; grace_ms -= 5) {
        siginfo_t info = {0};
        /* WNOWAIT leaves the zombie, so the pid stays reserved for kill(). */
        if (waitid(P_PID, (id_t)j->pid, &info, WEXITED | WNOHANG | WNOWAIT) == 0 && info.si_pid == j->pid) break;
        struct timespec t = {0, 5000000};
        nanosleep(&t, NULL);
    }
    kill(-j->pid, SIGKILL); /* also stops any grandchildren */
    while (waitpid(j->pid, &status, 0) < 0 && errno == EINTR) {}
    close(j->fd);
    j->pid = 0;
    j->fd = -1;
    j->out[j->len] = '\0';
    if (!WIFEXITED(status)) return 1;
    int tool = strcmp(j->action, "ping") == 0;
    return WEXITSTATUS(status) != 0 && !(tool && WEXITSTATUS(status) == 1 && strstr(j->out, "packets transmitted"));
}

/* ---- connection ---- */

typedef struct { int fd; char key[65]; unsigned long long tx, rx; char in[4096]; size_t used; } Conn;

static int send_all(int fd, const char *p, size_t n) {
    while (n) {
        ssize_t w = send(fd, p, n, MSG_NOSIGNAL);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return -1;
        p += w;
        n -= (size_t)w;
    }
    return 0;
}

static int send_frame(Conn *c, const Buf *b) {
    char prefix[40], mac[66];
    if (b->overflow) return -1;
    snprintf(prefix, sizeof(prefix), "A|%llu|", c->tx++);
    hmac_hex(c->key, prefix, b->data, b->len, mac);
    mac[64] = ' ';
    return send_all(c->fd, mac, 65) || send_all(c->fd, b->data, b->len) || send_all(c->fd, "\n", 1) ? -1 : 0;
}

/* Extracts one buffered line. Returns 1 if there was one, -1 if it is too long. */
static int next_line(Conn *c, char *out, size_t cap) {
    char *nl = memchr(c->in, '\n', c->used);
    if (!nl) return c->used == sizeof(c->in) ? -1 : 0;
    size_t n = (size_t)(nl - c->in);
    if (n >= cap) return -1;
    memcpy(out, c->in, n);
    out[n] = '\0';
    c->used -= n + 1;
    memmove(c->in, nl + 1, c->used);
    return 1;
}

static int fill(Conn *c) {
    ssize_t n = recv(c->fd, c->in + c->used, sizeof(c->in) - c->used, 0);
    if (n < 0 && errno == EINTR) return 0;
    if (n <= 0) return -1;
    c->used += (size_t)n;
    return 0;
}

static int wait_line(Conn *c, char *out, size_t cap) {
    int r;
    while ((r = next_line(c, out, cap)) == 0) if (!running || fill(c) != 0) return -1;
    return r == 1 ? 0 : -1;
}

/* The server only sends flat JSON whose string values need no escaping. */
static int json_field(const char *json, const char *key, char *out, size_t cap) {
    char needle[64];
    snprintf(needle, sizeof(needle), "\"%s\":\"", key);
    const char *p = strstr(json, needle);
    if (!p) return -1;
    p += strlen(needle);
    size_t n = strcspn(p, "\"\\");
    if (p[n] != '"' || n >= cap) return -1;
    memcpy(out, p, n);
    out[n] = '\0';
    return 0;
}

/* Checks the MAC and returns the JSON part of a frame, or NULL. */
static const char *open_frame(Conn *c, char *line) {
    char prefix[40], mac[65];
    size_t n = strlen(line);
    if (n < 67 || line[64] != ' ') return NULL;
    snprintf(prefix, sizeof(prefix), "S|%llu|", c->rx++);
    hmac_hex(c->key, prefix, line + 65, n - 65, mac);
    return mac_equal(mac, line) ? line + 65 : NULL;
}

static int authenticate(Conn *c, const char *token, const char *id) {
    char line[1024], type[16], snonce[65], cnonce[33], ctx[256], mac[65], got[65];
    if (wait_line(c, line, sizeof(line)) != 0 || json_field(line, "type", type, sizeof(type)) != 0 || strcmp(type, "HELLO") != 0 ||
        json_field(line, "nonce", snonce, sizeof(snonce)) != 0 || strlen(snonce) != 32) {
        fprintf(stderr, "Unexpected greeting. The server must be v1.0 or newer.\n");
        return -1;
    }
    if (random_hex(cnonce, 16) != 0) return -1;
    size_t n = (size_t)snprintf(ctx, sizeof(ctx), "%s|%s|%s", snonce, cnonce, id);
    hmac_hex(token, "agent|", ctx, n, mac);
    int len = snprintf(line, sizeof(line), "{\"type\":\"AUTH\",\"id\":\"%s\",\"nonce\":\"%s\",\"mac\":\"%s\"}\n", id, cnonce, mac);
    if (send_all(c->fd, line, (size_t)len) != 0) return -1;
    hmac_hex(token, "server|", ctx, n, mac);
    if (wait_line(c, line, sizeof(line)) != 0 || json_field(line, "mac", got, sizeof(got)) != 0 || strlen(got) != 64 || !mac_equal(mac, got)) {
        fprintf(stderr, "Authentication failed. The server and this agent must use the same secret.\n");
        return -1;
    }
    hmac_hex(token, "session|", ctx, n, c->key);
    return 0;
}

/* Waits for a signed announcement. Returns -1 on error or shutdown. */
static int discover(const char *token, char *host, size_t host_cap, char *port, size_t port_cap) {
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), on = 1, found = -1;
    if (fd < 0) return -1;
    struct sockaddr_in local = {.sin_family = AF_INET, .sin_port = htons(DISCOVERY_PORT), .sin_addr.s_addr = htonl(INADDR_ANY)};
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    if (bind(fd, (struct sockaddr *)&local, sizeof(local)) != 0) {
        fprintf(stderr, "Cannot listen on UDP %d: %s. Set LAB_SERVER to skip discovery.\n", DISCOVERY_PORT, strerror(errno));
        close(fd);
        return -1;
    }
    while (running && found != 0) {
        struct pollfd p = {fd, POLLIN, 0};
        if (poll(&p, 1, 2000) <= 0) continue;
        char buf[160], mac[65], got[65], msg[32], extra;
        struct sockaddr_in from;
        socklen_t fl = sizeof(from);
        int number;
        ssize_t n = recvfrom(fd, buf, sizeof(buf) - 1, 0, (struct sockaddr *)&from, &fl);
        if (n <= 0) continue;
        buf[n] = '\0';
        if (sscanf(buf, "LABCC2:%d:%64[0-9a-f]%c", &number, got, &extra) != 2 || strlen(got) != 64 || number < 1 || number > 65535) continue;
        snprintf(msg, sizeof(msg), "%d", number);
        hmac_hex(token, "discovery|", msg, strlen(msg), mac);
        if (!mac_equal(mac, got)) continue; /* another LAB, or an impostor */
        snprintf(port, port_cap, "%d", number);
        if (inet_ntop(AF_INET, &from.sin_addr, host, (socklen_t)host_cap)) found = 0;
    }
    close(fd);
    return found;
}

static int dial(const char *host, const char *port) {
    struct addrinfo hints = {.ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM}, *res = NULL;
    int rc = getaddrinfo(host, port, &hints, &res), fd = -1;
    if (rc != 0) { fprintf(stderr, "Cannot resolve %s: %s\n", host, gai_strerror(rc)); return -1; }
    for (struct addrinfo *a = res; a; a = a->ai_next) {
        fd = socket(a->ai_family, a->ai_socktype | SOCK_CLOEXEC, a->ai_protocol);
        if (fd < 0) continue;
        struct timeval tv = {.tv_sec = 8};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)); /* also bounds connect() */
        if (connect(fd, a->ai_addr, a->ai_addrlen) == 0) break;
        fprintf(stderr, "Cannot connect to %s:%s: %s\n", host, port, strerror(errno));
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

static int send_result(Conn *c, char *frame, const char *request, const char *output, int failed) {
    Buf b = {frame, FRAME_CAP, 0, 0};
    put(&b, "{\"type\":\"RESULT\",\"request_id\":");
    put_json(&b, request);
    put(&b, ",\"failed\":%s,\"output\":", failed ? "true" : "false");
    put_json(&b, output);
    put(&b, "}");
    return send_frame(c, &b);
}

static int send_register(Conn *c, char *frame) {
    struct utsname u;
    Buf b = {frame, FRAME_CAP, 0, 0};
    if (uname(&u) != 0) return -1;
    put(&b, "{\"type\":\"REGISTER\",\"version\":\"" VERSION "\",\"hostname\":");
    put_json(&b, u.nodename);
    put(&b, ",\"os\":");
    put_json(&b, u.sysname);
    put(&b, ",\"arch\":");
    put_json(&b, u.machine);
    put(&b, "}");
    return send_frame(c, &b);
}

/* Runs one authenticated session until the connection breaks. */
static void serve(Conn *c) {
    static char frame[FRAME_CAP];
    static Job job;
    char line[4096], type[16], action[32], target[256], request[64];
    long long next_beat = now_ms(), heard = next_beat;
    job.pid = 0;
    if (send_register(c, frame) != 0) return;
    while (running) {
        long long now = now_ms();
        if (now - heard > SERVER_SILENCE_MS) { fprintf(stderr, "The server stopped answering.\n"); break; }
        if (now >= next_beat) {
            Buf b = {frame, FRAME_CAP, 0, 0};
            build_heartbeat(&b);
            if (send_frame(c, &b) != 0) break;
            next_beat = now + HEARTBEAT_MS;
        }
        if (job.pid && now >= job.deadline) {
            job_finish(&job, 0);
            if (send_result(c, frame, job.request, "The check took too long and was stopped.", 1) != 0) break;
        }
        struct pollfd p[2] = {{c->fd, POLLIN, 0}, {job.pid ? job.fd : -1, POLLIN, 0}};
        long long wait = next_beat - now_ms();
        if (poll(p, 2, wait < 0 ? 0 : wait > HEARTBEAT_MS ? HEARTBEAT_MS : (int)wait) < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (p[1].revents && job.pid && job_read(&job)) {
            int failed = job_finish(&job, 1000);
            const char *out = job.len ? job.out : failed ? "The check failed without any output." : "";
            if (send_result(c, frame, job.request, out, failed) != 0) break;
        }
        if (!p[0].revents) continue;
        if (fill(c) != 0) break;
        int r;
        while ((r = next_line(c, line, sizeof(line))) == 1) {
            const char *json = open_frame(c, line);
            if (!json || json_field(json, "type", type, sizeof(type)) != 0) { r = -1; break; }
            heard = now_ms();
            if (strcmp(type, "RUN") != 0) continue;
            if (json_field(json, "action", action, sizeof(action)) != 0 || json_field(json, "request_id", request, sizeof(request)) != 0) continue;
            if (json_field(json, "target", target, sizeof(target)) != 0) *target = '\0';
            const char *problem = job.pid ? "The agent is busy with another check." : job_start(&job, action, target) != 0 ? "The agent could not start the check." : NULL;
            if (!problem) snprintf(job.request, sizeof(job.request), "%s", request);
            else if (send_result(c, frame, request, problem, 1) != 0) { r = -1; break; }
        }
        if (r < 0) { fprintf(stderr, "Invalid message from the server.\n"); break; }
    }
    if (job.pid) job_finish(&job, 0);
}

static int load_token(char *out, size_t cap) {
    const char *env = getenv("LAB_SHARED_TOKEN"), *file = getenv("LAB_TOKEN_FILE");
    if (env && *env) { if (snprintf(out, cap, "%s", env) >= (int)cap) return -1; }
    else if (!file || !*file || read_file(file, out, cap) != 0) return -1;
    return strlen(out) >= 24 ? 0 : -1;
}

int main(int argc, char **argv) {
    char token[512], id[80], host[256], port[16];
    if (argc == 2 && strcmp(argv[1], "--version") == 0) { puts(VERSION); return 0; }
    if (argc == 3 && strcmp(argv[1], "--check") == 0) { setenv("LC_ALL", "C", 1); run_check(argv[2], ""); }
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (load_token(token, sizeof(token)) != 0) {
        fprintf(stderr, "Set LAB_SHARED_TOKEN (or LAB_TOKEN_FILE) to the server's secret, 24 characters or more.\n");
        return 2;
    }
    if (load_or_create_id(id, sizeof(id)) != 0) { fprintf(stderr, "Could not load or create the agent ID in ~/.config/lab-control-center.\n"); return 1; }
    /* Tool output must be in English to be parsed, and sbin holds traceroute on some systems. */
    setenv("LC_ALL", "C", 1);
    const char *path = getenv("PATH");
    char full[4096];
    if (snprintf(full, sizeof(full), "%s:/usr/sbin:/sbin", path && *path ? path : "/usr/bin:/bin") < (int)sizeof(full)) setenv("PATH", full, 1);
    struct sigaction sa = {.sa_handler = on_signal}; /* no SA_RESTART: signals must interrupt waits */
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    const char *fixed = getenv("LAB_SERVER");
    if (fixed && !*fixed) fixed = NULL;
    printf("LAB agent %s, ID %s\n", VERSION, id);
    long delay = 1000;
    while (running) {
        static Conn c;
        int ok = 0;
        if (fixed) { /* host or host:port */
            const char *colon = strrchr(fixed, ':');
            if (colon && strchr(fixed, ':') == colon) {
                snprintf(host, sizeof(host), "%.*s", (int)(colon - fixed), fixed);
                snprintf(port, sizeof(port), "%s", colon + 1);
            } else {
                snprintf(host, sizeof(host), "%s", fixed);
                snprintf(port, sizeof(port), "%s", DEFAULT_PORT);
            }
            ok = 1;
        } else {
            puts("Looking for a LAB server on the local network...");
            ok = discover(token, host, sizeof(host), port, sizeof(port)) == 0;
        }
        memset(&c, 0, sizeof(c));
        if (ok && running && (c.fd = dial(host, port)) >= 0) {
            if (authenticate(&c, token, id) == 0) {
                printf("Connected to %s:%s\n", host, port);
                delay = 1000;
                serve(&c);
                if (running) puts("Connection lost.");
            }
            close(c.fd);
        }
        sleep_ms(delay + (long)(getpid() % 500)); /* back off, and spread a fleet's reconnections */
        delay = delay * 2 > 30000 ? 30000 : delay * 2;
    }
    puts("Agent stopped.");
    return 0;
}
