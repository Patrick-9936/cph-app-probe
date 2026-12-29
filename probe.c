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
#include <sys/wait.h>
#include <sys/stat.h>
#include <sys/uio.h>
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
static void probe(const char *name, long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    int pfd[2]; if (pipe(pfd)) return;
    pid_t pid = fork();
    if (pid == 0) {
        close(pfd[0]);
        errno = 0;
        long r = syscall(nr, a0, a1, a2, a3, a4, a5);
        int e = errno;
        char buf[256];
        int n = snprintf(buf, sizeof(buf), "%ld %d", r, e);
        write(pfd[1], buf, n); _exit(0);
    }
    close(pfd[1]);
    char buf[256] = {0}; ssize_t n = read(pfd[0], buf, sizeof(buf)-1); close(pfd[0]);
    int st = 0; waitpid(pid, &st, 0);
    if (WIFSIGNALED(st)) {
        p("SYSCALL %-24s nr=%3ld -> KILLED sig=%d%s", name, nr, WTERMSIG(st), WTERMSIG(st)==SIGSYS?" (SECCOMP)":"");
    } else {
        long r = -999; int e = -1; sscanf(buf, "%ld %d", &r, &e);
        p("SYSCALL %-24s nr=%3ld -> ret=%ld errno=%d (%s)", name, nr, r, e, r < 0 ? strerror(e) : "ok");
    }
}
int main(void) {
    p("=== probe2 uid=%d euid=%d pid=%d ===", getuid(), geteuid(), getpid());
    int sv[2]; socketpair(AF_UNIX, SOCK_STREAM|SOCK_CLOEXEC, 0, sv);
    int pp[2]; pipe(pp);
    int s6 = socket(AF_INET6, SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC, 0);
    struct perf_event_attr pe; memset(&pe, 0, sizeof(pe));
    pe.type = PERF_TYPE_SOFTWARE; pe.size = sizeof(pe); pe.config = PERF_COUNT_SW_CPU_CLOCK;
    pe.sample_period = 1; pe.sample_type = PERF_SAMPLE_IP; pe.exclude_user = 1; pe.disabled = 1;
    struct sock_filter ins[] = { {BPF_RET|BPF_K,0,0,0xffffffffU} };
    struct sock_fprog fp = {1, ins};

    probe("setresuid(self)", __NR_setresuid, getuid(), getuid(), getuid(), 0,0,0);
    probe("setresgid(self)", __NR_setresgid, getgid(), getgid(), getgid(), 0,0,0);
    probe("setreuid(2000)", __NR_setreuid, 2000, 2000, 0,0,0,0);
    probe("setuid(0)", __NR_setuid, 0,0,0,0,0,0);
    probe("setgid(0)", __NR_setgid, 0,0,0,0,0,0);
    probe("setgroups", __NR_setgroups, 0, 0, 0,0,0,0);
    probe("perf_event_open", __NR_perf_event_open, (long)&pe, 0, -1, -1, 0, 0);
    probe("socket(AF_INET6)", __NR_socket, AF_INET6, SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC, 0, 0,0,0);
    probe("setsockopt(FILTER)", __NR_setsockopt, s6, SOL_SOCKET, SO_ATTACH_FILTER, (long)&fp, sizeof(fp), 0);
    probe("socketpair(AF_UNIX)", __NR_socketpair, AF_UNIX, SOCK_STREAM|SOCK_CLOEXEC, 0, (long)sv, 0, 0);
    probe("ioctl(FIONREAD)", __NR_ioctl, s6, FIONREAD, 0, 0,0,0);
    probe("pipe2", __NR_pipe2, (long)pp, O_CLOEXEC, 0,0,0,0);
    probe("fcntl(F_SETPIPE_SZ)", __NR_fcntl, pp[1], F_SETPIPE_SZ, 131072, 0,0,0);
    probe("sched_setaffinity", __NR_sched_setaffinity, 0, 8, (long)&(cpu_set_t){0}, 0,0,0);
    probe("klogctl(3)", __NR_syslog, 3, 0, 0, 0,0,0);
    probe("prctl(PR_SET_NAME)", __NR_prctl, PR_SET_NAME, (long)"x", 0,0,0,0);
    probe("finit_module", SYS_finit_module, -1, (long)"", 0, 0,0,0);
    probe("init_module", SYS_init_module, 0, 0, (long)"", 0,0,0);
    probe("delete_module", SYS_delete_module, (long)"x", 0, 0,0,0,0);
    probe("mount", __NR_mount, 0, 0, 0, 0,0,0);
    probe("unshare", __NR_unshare, 0, 0,0,0,0,0);
    probe("setns", __NR_setns, -1, 0, 0,0,0,0);
    probe("ptrace", __NR_ptrace, 0, 0, 0, 0,0,0);
    probe("process_vm_readv", __NR_process_vm_readv, getpid(), 0, 0, 0, 0, 0);
    probe("userfaultfd", __NR_userfaultfd, 0, 0,0,0,0,0);
    probe("memfd_create", __NR_memfd_create, (long)"x", 0, 0,0,0,0);
    probe("bpf", __NR_bpf, 0, 0, 0, 0,0,0);
    probe("keyctl", __NR_keyctl, 0, 0, 0, 0,0,0);
    probe("seccomp", __NR_seccomp, 0, 0, 0, 0,0,0);
    probe("openat(/proc/self/status)", __NR_openat, AT_FDCWD, (long)"/proc/self/status", O_RDONLY, 0,0,0);
    probe("openat(/proc/kallsyms)", __NR_openat, AT_FDCWD, (long)"/proc/kallsyms", O_RDONLY, 0,0,0);
    probe("openat(tracefs id)", __NR_openat, AT_FDCWD, (long)"/sys/kernel/tracing/events/kmem/kmem_cache_alloc/id", O_RDONLY, 0,0,0);
    probe("openat(/data/local/tmp/x)", __NR_openat, AT_FDCWD, (long)"/data/local/tmp/probe_x", O_WRONLY|O_CREAT, 0666,0,0);
    probe("access(root_run)", __NR_faccessat, AT_FDCWD, (long)"/data/local/tmp/root_run.sh", R_OK, 0,0,0);
    probe("getuid", __NR_getuid, 0,0,0,0,0,0);
    probe("gettid", __NR_gettid, 0,0,0,0,0,0);
    probe("sendmsg", __NR_sendmsg, sv[0], 0, 0, 0,0,0);
    probe("setsockopt(SO_SNDBUF)", __NR_setsockopt, sv[0], SOL_SOCKET, SO_SNDBUF, (long)&(int){4194304}, 4, 0);
    probe("sched_yield", __NR_sched_yield, 0,0,0,0,0,0);
    probe("msync", __NR_msync, 0, 0, 0,0,0,0);
    probe("madvise", __NR_madvise, 0, 0, 0,0,0,0);
    probe("clone", __NR_clone, 0, 0, 0,0,0,0);
    probe("rt_sigreturn", -1, 0,0,0,0,0,0);
    struct rlimit rl; getrlimit(RLIMIT_NOFILE, &rl);
    p("rlimit NOFILE cur=%llu max=%llu", (unsigned long long)rl.rlim_cur, (unsigned long long)rl.rlim_max);
    char b[256] = {0}; int f = open("/proc/self/status", O_RDONLY); if (f>=0) { read(f,b,sizeof(b)-1); close(f); }
    char *sc = strstr(b, "Seccomp:"); if (sc) { char *nl = strchr(sc,'\n'); if (nl) *nl=0; p("%s", sc); }
    p("=== probe2 done ===");
    return 0;
}
