/* usage: mkfilter <out.bpf>
 * Writes a raw seccomp filter (x86_64) for the baseline of sandbox-plan.md 7.2 and 7.3:
 *   - default allow;
 *   - EPERM for mount and namespace operations, BPF and perf, module loading, kernel keys,
 *     process-memory authority, io_uring, and a few host-administration calls;
 *   - clone3 -> ENOSYS, so that libc falls back to clone, whose flags a filter can read;
 *   - clone with any namespace flag -> EPERM;
 *   - socket(): AF_UNIX, AF_INET, AF_INET6, and AF_NETLINK with protocol NETLINK_ROUTE;
 *     socketpair(): AF_UNIX; every other family -> EAFNOSUPPORT;
 *   - ioctl TIOCSTI and TIOCLINUX -> EPERM;
 *   - any other architecture -> kill; the x32 entry -> ENOSYS.
 * Arguments are compared on their low 32 bits, which is what the kernel uses for an int.
 * Loaded by `setpriv --seccomp-filter`. Throwaway spike code. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdio.h>
#include <unistd.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/socket.h>
#include <sys/syscall.h>

static struct sock_filter prog[512];
static int n;
static void ins(unsigned short code, unsigned char jt, unsigned char jf, unsigned int k) {
    prog[n++] = (struct sock_filter){code, jt, jf, k};
}
#define LD(off) ins(BPF_LD | BPF_W | BPF_ABS, 0, 0, (off))
#define RET(v) ins(BPF_RET | BPF_K, 0, 0, (v))
#define JEQ(k, jt, jf) ins(BPF_JMP | BPF_JEQ | BPF_K, (jt), (jf), (k))
#define ERR(e) (SECCOMP_RET_ERRNO | (e))
#define NR offsetof(struct seccomp_data, nr)
#define ARCH offsetof(struct seccomp_data, arch)
#define ARG_LO(i) (offsetof(struct seccomp_data, args) + 8 * (i)) /* little-endian: low word first */
static void deny(int nr, int e) { JEQ(nr, 0, 1); RET(ERR(e)); }

int main(int argc, char **argv) {
    static const int eperm[] = {
        SYS_mount, SYS_umount2, SYS_pivot_root, SYS_chroot, SYS_move_mount, SYS_fsopen, SYS_fsconfig,
        SYS_fsmount, SYS_fspick, SYS_open_tree, SYS_mount_setattr, SYS_unshare, SYS_setns,
        SYS_bpf, SYS_perf_event_open, SYS_init_module, SYS_finit_module, SYS_delete_module,
        SYS_kexec_load, SYS_kexec_file_load, SYS_keyctl, SYS_add_key, SYS_request_key,
        SYS_ptrace, SYS_process_vm_readv, SYS_process_vm_writev, SYS_pidfd_getfd, SYS_userfaultfd,
        SYS_io_uring_setup, SYS_io_uring_enter, SYS_io_uring_register,
        SYS_swapon, SYS_swapoff, SYS_reboot, SYS_acct, SYS_quotactl, SYS_open_by_handle_at, SYS_syslog,
    };
    if (argc != 2) { fprintf(stderr, "usage: mkfilter <out.bpf>\n"); return 2; }

    LD(ARCH); JEQ(AUDIT_ARCH_X86_64, 1, 0); RET(SECCOMP_RET_KILL_PROCESS);
    LD(NR);
    ins(BPF_JMP | BPF_JGE | BPF_K, 0, 1, 0x40000000); RET(ERR(ENOSYS)); /* x32 */
    for (unsigned i = 0; i < sizeof eperm / sizeof eperm[0]; i++) deny(eperm[i], EPERM);
    deny(SYS_clone3, ENOSYS);

    /* clone(flags, ...): refuse CLONE_NEWNS|NEWCGROUP|NEWUTS|NEWIPC|NEWUSER|NEWPID|NEWNET */
    JEQ(SYS_clone, 0, 4);
    LD(ARG_LO(0));
    ins(BPF_JMP | BPF_JSET | BPF_K, 0, 1, 0x7E020000);
    RET(ERR(EPERM));
    RET(SECCOMP_RET_ALLOW);

    /* ioctl(fd, request, ...): refuse terminal input injection */
    JEQ(SYS_ioctl, 0, 5);
    LD(ARG_LO(1));
    JEQ(0x5412 /* TIOCSTI */, 1, 0);
    JEQ(0x541C /* TIOCLINUX */, 0, 1);
    RET(ERR(EPERM));
    RET(SECCOMP_RET_ALLOW);

    /* socket(domain, type, protocol) */
    JEQ(SYS_socket, 0, 9);
    LD(ARG_LO(0));
    JEQ(AF_UNIX, 5, 0);
    JEQ(AF_INET, 4, 0);
    JEQ(AF_INET6, 3, 0);
    JEQ(AF_NETLINK, 0, 3);
    LD(ARG_LO(2));
    JEQ(0 /* NETLINK_ROUTE */, 0, 1);
    RET(SECCOMP_RET_ALLOW);
    RET(ERR(EAFNOSUPPORT));

    /* socketpair(domain, ...) */
    JEQ(SYS_socketpair, 0, 4);
    LD(ARG_LO(0));
    JEQ(AF_UNIX, 0, 1);
    RET(SECCOMP_RET_ALLOW);
    RET(ERR(EAFNOSUPPORT));

    RET(SECCOMP_RET_ALLOW);

    int fd = open(argv[1], O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0 || write(fd, prog, n * sizeof prog[0]) != (ssize_t)(n * sizeof prog[0])) { perror("write filter"); return 1; }
    close(fd);
    fprintf(stderr, "mkfilter: %d instructions, %zu bytes\n", n, n * sizeof prog[0]);
    return 0;
}
