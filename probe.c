#define _GNU_SOURCE
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#include <sched.h>
#include <pthread.h>
#include <sys/syscall.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/mman.h>
#include <sys/ioctl.h>
#include <sys/klog.h>
#include <sys/prctl.h>
#include <linux/filter.h>
#include <linux/perf_event.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>

static void p(const char *fmt, ...) {
    char b[1024]; va_list ap; va_start(ap, fmt);
    vsnprintf(b, sizeof(b), fmt, ap); va_end(ap);
    write(1, b, strlen(b)); write(1, "\n", 1);
}

static int t_syscall(const char *name, long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    errno = 0; long r = syscall(nr, a0, a1, a2, a3, a4, a5);
    p("SYSCALL %s nr=%ld -> %ld errno=%d (%s)", name, nr, r, r < 0 ? errno : 0, r < 0 ? strerror(errno) : "ok");
    return (int)r;
}
int main(void) {
    p("=== probe uid=%d euid=%d pid=%d ===", getuid(), geteuid(), getpid());
    struct rlimit rl; getrlimit(RLIMIT_NOFILE, &rl);
    p("rlimit NOFILE cur=%llu max=%llu", (unsigned long long)rl.rlim_cur, (unsigned long long)rl.rlim_max);
    struct rlimit want = {32768, 32768};
    errno = 0; int sr = setrlimit(RLIMIT_NOFILE, &want);
    p("setrlimit(32768) -> %d errno=%d (%s)", sr, errno, strerror(errno));
    getrlimit(RLIMIT_NOFILE, &rl);
    p("rlimit NOFILE now cur=%llu max=%llu", (unsigned long long)rl.rlim_cur, (unsigned long long)rl.rlim_max);

    pid_t me = getpid();
    t_syscall("setresuid(self)", __NR_setresuid, getuid(), getuid(), getuid(), 0,0,0);
    t_syscall("setreuid(2000,2000)", __NR_setreuid, 2000, 2000, 0,0,0,0);
    t_syscall("setuid(0)", __NR_setuid, 0,0,0,0,0,0);
    t_syscall("setresuid(0,0,0)", __NR_setresuid, 0,0,0,0,0,0);

    struct perf_event_attr pe; memset(&pe, 0, sizeof(pe));
    pe.type = PERF_TYPE_SOFTWARE; pe.size = sizeof(pe); pe.config = PERF_COUNT_SW_CPU_CLOCK;
    pe.sample_period = 1; pe.sample_type = PERF_SAMPLE_IP; pe.exclude_user = 1; pe.disabled = 1;
    t_syscall("perf_event_open(cpuclock)", __NR_perf_event_open, (long)&pe, 0, -1, -1, 0, 0);

    int s6 = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    p("socket(AF_INET6)=%d errno=%d", s6, errno);
    struct sock_filter ins[] = { {BPF_RET|BPF_K,0,0,0xffffffffU} };
    struct sock_fprog fp = {1, ins};
    errno = 0; int as = setsockopt(s6, SOL_SOCKET, SO_ATTACH_FILTER, &fp, sizeof(fp));
    p("setsockopt SO_ATTACH_FILTER=%d errno=%d (%s)", as, errno, strerror(errno));
    struct sockaddr_in6 a = { .sin6_family=AF_INET6, .sin6_addr=IN6ADDR_LOOPBACK_INIT, .sin6_port=htons(0) };
    errno = 0; int br = bind(s6, (struct sockaddr*)&a, sizeof(a));
    p("bind=%d errno=%d", br, errno);
    errno = 0; int lr = listen(s6, 16); p("listen=%d errno=%d", lr, errno);
    int sv[2]; errno = 0; int spr = socketpair(AF_UNIX, SOCK_STREAM|SOCK_CLOEXEC, 0, sv);
    p("socketpair=%d errno=%d", spr, errno);
    int q = 0; errno = 0; int ir = ioctl(s6, FIONREAD, &q); p("ioctl FIONREAD=%d errno=%d", ir, errno);

    errno = 0; int pp[2]; int pr = pipe(pp); p("pipe=%d errno=%d", pr, errno);
    if (pr == 0) { errno = 0; int sz = fcntl(pp[1], F_SETPIPE_SZ, 131072); p("F_SETPIPE_SZ(131072)=%d errno=%d (%s)", sz, errno, strerror(errno)); }

    int kfd = open("/proc/kmsg", O_RDONLY|O_NONBLOCK);
    p("open /proc/kmsg=%d errno=%d", kfd, errno);
    errno = 0; long kr = syscall(SYS_syslog, 3, NULL, 0); p("syslog(3)=%ld errno=%d (%s)", kr, errno, strerror(errno));

    const char *paths[] = {
        "/sys/kernel/tracing/events/kmem/kmem_cache_alloc/id",
        "/sys/kernel/tracing/events/kmem/kmem_cache_alloc/format",
        "/sys/fs/selinux/enforce",
        "/proc/sys/kernel/perf_event_paranoid",
        "/proc/sys/kernel/kptr_restrict",
        "/proc/kallsyms",
        "/proc/self/stack",
        "/proc/self/wchan",
        "/data/local/tmp/probe_test",
        NULL
    };
    for (int i = 0; paths[i]; i++) {
        errno = 0; int fd = open(paths[i], O_RDONLY);
        char buf[128] = {0};
        if (fd >= 0) { ssize_t n = read(fd, buf, sizeof(buf)-1); if (n < 0) n = 0; buf[n] = 0; for (int k=0;k<n;k++) if (buf[k]=='\n') buf[k]=' '; p("OPEN %s ok first=\"%.80s\"", paths[i], buf); close(fd); }
        else p("OPEN %s FAIL errno=%d (%s)", paths[i], errno, strerror(errno));
    }
    errno = 0; int wf = open("/data/local/tmp/probe_test", O_WRONLY|O_CREAT|O_TRUNC, 0666);
    p("WRITE /data/local/tmp/probe_test -> %d errno=%d (%s)", wf, errno, strerror(errno));
    if (wf >= 0) { write(wf, "x", 1); close(wf); }

    errno = 0; int ffd = open("/data/local/tmp/root_run.sh", O_RDONLY); p("OPEN /data/local/tmp/root_run.sh=%d errno=%d", ffd, errno); if (ffd>=0) close(ffd);

    int ksu = open("/dev/ksu", O_RDWR); p("open /dev/ksu=%d errno=%d", ksu, errno);
    errno = 0; long fm = syscall(SYS_finit_module, -1, "", 0); p("finit_module(-1)=%ld errno=%d (%s)", fm, errno, strerror(errno));

    int myfd = open("/proc/self/status", O_RDONLY); char sb[4096] = {0}; if (myfd>=0) { read(myfd, sb, sizeof(sb)-1); close(myfd); }
    char *sec = strstr(sb, "Seccomp:"); if (sec) { char *nl = strchr(sec, '\n'); if (nl) *nl=0; p("%s", sec); }
    p("=== probe done ===");
    return 0;
}
