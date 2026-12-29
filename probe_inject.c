#define _GNU_SOURCE
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/syscall.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/stat.h>
#include <elf.h>
#include <sys/mman.h>

static void p(const char *fmt, ...) {
    char b[512]; va_list ap; va_start(ap, fmt);
    vsnprintf(b, sizeof(b), fmt, ap); va_end(ap);
    write(1, b, strlen(b)); write(1, "\n", 1);
}
#ifndef PTRACE_GETREGSET
#define PTRACE_GETREGSET 0x4204
#define PTRACE_SETREGSET 0x4205
#endif
struct arm64_pt_regs { unsigned long regs[31]; unsigned long sp; unsigned long pc; unsigned long pstate; };

static int ptrace_getregs(pid_t pid, struct arm64_pt_regs *r) {
    struct iovec iov = { r, sizeof(*r) };
    return ptrace(PTRACE_GETREGSET, pid, (void*)NT_PRSTATUS, &iov);
}
static int ptrace_setregs(pid_t pid, struct arm64_pt_regs *r) {
    struct iovec iov = { r, sizeof(*r) };
    return ptrace(PTRACE_SETREGSET, pid, (void*)NT_PRSTATUS, &iov);
}
static unsigned long find_svc(pid_t pid) {
    char path[64]; snprintf(path, sizeof(path), "/proc/%d/maps", (int)pid);
    FILE *f = fopen(path, "r"); if (!f) return 0;
    char line[512]; unsigned long found = 0;
    while (fgets(line, sizeof(line), f)) {
        unsigned long a, b; char perms[8]; char name[256] = "";
        if (sscanf(line, "%lx-%lx %7s %*s %*s %*s %255s", &a, &b, perms, name) < 3) continue;
        if (perms[2] != 'x') continue;
        if (!strstr(name, "libc.so") && !strstr(name, "libc.")) continue;
        // read via process_vm_readv
        unsigned char buf[4096];
        for (unsigned long addr = a; addr + 4 <= b; addr += sizeof(buf)) {
            size_t len = (b - addr) < sizeof(buf) ? (b - addr) : sizeof(buf);
            struct iovec loc = { buf, len }, rem = { (void*)addr, len };
            ssize_t n = process_vm_readv(pid, &loc, 1, &rem, 1, 0);
            if (n <= 0) break;
            for (ssize_t i = 0; i + 4 <= n; i += 4) {
                unsigned int ins = *(unsigned int*)(buf + i);
                if (ins == 0xd4000001U) { found = addr + i; break; }
            }
            if (found) break;
        }
        if (found) break;
    }
    fclose(f);
    return found;
}
static long inject_syscall(pid_t pid, unsigned long svc, long nr, long a0, long a1, long a2, long a3) {
    struct arm64_pt_regs save, r;
    if (ptrace_getregs(pid, &save)) { p("getregs err=%d", errno); return -999; }
    r = save;
    r.regs[8] = nr; r.regs[0] = a0; r.regs[1] = a1; r.regs[2] = a2; r.regs[3] = a3; r.pc = svc;
    if (ptrace_setregs(pid, &r)) { p("setregs err=%d", errno); return -998; }
    int st;
    ptrace(PTRACE_SYSCALL, pid, 0, 0); waitpid(pid, &st, 0);
    ptrace(PTRACE_SYSCALL, pid, 0, 0); waitpid(pid, &st, 0);
    struct arm64_pt_regs out; ptrace_getregs(pid, &out);
    long ret = (long)out.regs[0];
    ptrace_setregs(pid, &save);
    return ret;
}
int main(int argc, char **argv) {
    p("=== probe_inject mode=%s uid=%d ===", argc>1?argv[1]:"self", getuid());
    // test ptrace injection on own child
    pid_t c = fork();
    if (c == 0) { for(;;) pause(); }
    usleep(50000);
    if (ptrace(PTRACE_ATTACH, c, 0, 0)) p("attach err=%d", errno);
    int st; waitpid(c, &st, 0);
    unsigned long svc = find_svc(c);
    p("svc addr=%#lx", svc);
    if (svc) {
        long g = inject_syscall(c, svc, __NR_getuid, 0,0,0,0);
        p("injected getuid -> %ld (parent uid=%d)", g, getuid());
        long pid2 = inject_syscall(c, svc, __NR_getpid, 0,0,0,0);
        p("injected getpid -> %ld (child pid=%d)", pid2, (long)c);
        long k = -1;
        // test openat of path in child stack
        struct arm64_pt_regs rr; ptrace_getregs(c, &rr);
        unsigned long str = (rr.sp - 0x400) & ~0xfUL;
        const char *path = "/data/local/tmp/root_run.sh";
        char tmp[64]; memset(tmp, 0, sizeof(tmp));
        for (size_t i = 0; i <= strlen(path); i += 8) {
            unsigned long w = 0; memcpy(&w, path + i, (strlen(path)+1 - i) < 8 ? (strlen(path)+1 - i) : 8);
            ptrace(PTRACE_POKEDATA, c, (void*)(str + i), (void*)w);
        }
        long fd = inject_syscall(c, svc, __NR_openat, -100, str, O_RDONLY, 0);
        p("injected openat -> %ld (errno if neg: %ld)", fd, -fd);
        if (fd >= 0) {
            long fm = inject_syscall(c, svc, __NR_finit_module, fd, str + 64, 0, 0); // params junk empty? use empty at str+64 zero
            p("injected finit_module -> %ld errno=%ld", fm, -fm);
            inject_syscall(c, svc, __NR_close, fd, 0, 0, 0);
        }
    }
    ptrace(PTRACE_DETACH, c, 0, 0);
    kill(c, SIGKILL); waitpid(c, &st, 0);

    // fs syscalls from app context
    const char *d = getenv("HOME"); if (!d) d = "/data/local/tmp";
    char path[256], path2[256];
    snprintf(path, sizeof(path), "%s/fs_test_dir", d);
    snprintf(path2, sizeof(path2), "%s/fs_test_file", d);
    errno=0; int r = mkdir(path, 0755); p("mkdir -> %d errno=%d", r, errno);
    errno=0; r = chmod(path, 0777); p("chmod -> %d errno=%d", r, errno);
    errno=0; r = chown(path, 0, 0); p("chown -> %d errno=%d", r, errno);
    int f = open(path2, O_CREAT|O_WRONLY|O_TRUNC, 0644); p("open create -> %d errno=%d", f, errno);
    if (f>=0) { write(f, "x", 1); close(f); }
    errno=0; r = chmod(path2, 0755); p("chmod file -> %d errno=%d", r, errno);
    errno=0; r = rename(path2, path); p("rename file over dir -> %d errno=%d", r, errno);
    errno=0; r = symlink("/data/adb/ksud", path2); p("symlink -> %d errno=%d", r, errno);
    errno=0; r = unlink(path2); p("unlink -> %d errno=%d", r, errno);
    errno=0; r = lchown(path, 0, 0); p("lchown -> %d errno=%d", r, errno);
    errno=0; r = setxattr(path, "user.x", "y", 1, 0); p("setxattr -> %d errno=%d", r, errno);
    errno=0; r = rmdir(path); p("rmdir -> %d errno=%d", r, errno);
    errno=0; long uc = syscall(SYS_unlinkat, AT_FDCWD, path2, 0); p("unlinkat -> %ld errno=%d", uc, errno);
    errno=0; r = kill(1, 0); p("kill(1,0) -> %d errno=%d", r, errno);
    p("=== probe_inject done ===");
    return 0;
}
