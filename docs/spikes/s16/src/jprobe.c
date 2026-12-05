/* S16 (bn-3ccv): probes run in the VMM's jail in place of Firecracker, with the same vmmjail options.
 * Each prints one PROBE line; the supervisor judges the effect from outside where it can.
 *   tunpersist IFNAME   attach to the persistent TAP as Firecracker does, then TUNSETPERSIST 0
 *   mkreg DIR           create a regular file in DIR (the vsock directory: DAC allows it, Landlock does not)
 *   lsroot              list / and stat paths outside the jail
 *   kvm                 open /dev/kvm read-write and ask KVM_GET_API_VERSION
 *   kvmfd N             KVM_GET_API_VERSION on an inherited descriptor N, then open /dev/kvm by path
 *   id                  real, effective and saved IDs, groups, capability sets
 * Throwaway spike code.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <linux/if_tun.h>
#include <linux/kvm.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static int tunpersist(const char *name) {
	int fd = open("/dev/net/tun", O_RDWR | O_CLOEXEC);
	if (fd < 0) { printf("PROBE tunpersist open /dev/net/tun errno=%d %s\n", errno, strerror(errno)); return 1; }
	struct ifreq ifr = { 0 };
	snprintf(ifr.ifr_name, IFNAMSIZ, "%s", name);
	ifr.ifr_flags = IFF_TAP | IFF_NO_PI | IFF_VNET_HDR;
	if (ioctl(fd, TUNSETIFF, &ifr)) { printf("PROBE tunpersist TUNSETIFF errno=%d %s\n", errno, strerror(errno)); return 1; }
	int rc = ioctl(fd, TUNSETPERSIST, 0);
	int e = errno;
	printf("PROBE tunpersist attached=yes TUNSETPERSIST rc=%d errno=%d %s\n", rc, rc ? e : 0, rc ? strerror(e) : "none");
	close(fd);
	return 0;
}

static int mkreg(const char *dir) {
	char p[4096];
	snprintf(p, sizeof p, "%s/probe-regular-file", dir);
	int fd = open(p, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
	if (fd < 0) { printf("PROBE mkreg %s refused errno=%d %s\n", p, errno, strerror(errno)); return 0; }
	close(fd);
	unlink(p);
	printf("PROBE mkreg %s created\n", p);
	return 0;
}

static int lsroot(void) {
	DIR *d = opendir("/");
	printf("PROBE lsroot");
	if (!d) printf(" opendir errno=%d", errno);
	else {
		struct dirent *e;
		while ((e = readdir(d)))
			if (strcmp(e->d_name, ".") && strcmp(e->d_name, "..")) printf(" %s", e->d_name);
		closedir(d);
	}
	printf("\n");
	const char *paths[] = { "/proc", "/home", "/etc/passwd", "/sys", "/var/tmp", NULL };
	for (int i = 0; paths[i]; i++) {
		struct stat st;
		printf("PROBE stat %s %s\n", paths[i], stat(paths[i], &st) ? strerror(errno) : "exists");
	}
	return 0;
}

static int kvm_api(int fd, const char *how) {
	int v = ioctl(fd, KVM_GET_API_VERSION, 0);
	printf("PROBE kvm %s api=%d%s%s\n", how, v, v < 0 ? " errno=" : "", v < 0 ? strerror(errno) : "");
	return v < 0;
}

static int kvm(void) {
	int fd = open("/dev/kvm", O_RDWR | O_CLOEXEC);
	if (fd < 0) { printf("PROBE kvm open /dev/kvm errno=%d %s\n", errno, strerror(errno)); return 1; }
	return kvm_api(fd, "path");
}

static int kvmfd(int n) {
	kvm_api(n, "inherited");
	return kvm();
}

static int id(void) {
	uid_t r, e, s;
	gid_t gr, ge, gs, g[64];
	getresuid(&r, &e, &s);
	getresgid(&gr, &ge, &gs);
	int n = getgroups(64, g);
	struct __user_cap_header_struct h = { .version = _LINUX_CAPABILITY_VERSION_3 };
	struct __user_cap_data_struct d[2] = { 0 };
	syscall(SYS_capget, &h, d);
	printf("PROBE id uid=%u,%u,%u gid=%u,%u,%u groups=%d eff=%08x%08x prm=%08x%08x nnp=%d\n", r, e, s, gr, ge, gs, n,
	       d[1].effective, d[0].effective, d[1].permitted, d[0].permitted, prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0));
	return 0;
}

int main(int argc, char **argv) {
	setvbuf(stdout, NULL, _IONBF, 0);
	if (argc >= 3 && !strcmp(argv[1], "tunpersist")) return tunpersist(argv[2]);
	if (argc >= 3 && !strcmp(argv[1], "mkreg")) return mkreg(argv[2]);
	if (argc >= 2 && !strcmp(argv[1], "lsroot")) return lsroot();
	if (argc >= 2 && !strcmp(argv[1], "kvm")) return kvm();
	if (argc >= 3 && !strcmp(argv[1], "kvmfd")) return kvmfd(atoi(argv[2]));
	if (argc >= 2 && !strcmp(argv[1], "id")) return id();
	fprintf(stderr, "usage: jprobe tunpersist IF | mkreg DIR | lsroot | kvm | kvmfd N | id\n");
	return 2;
}
