/* S16 (bn-3ccv): /init of the guest's initrd. Mounts the Firecracker CI root file system (/dev/vda, squashfs,
 * read-only) at /sysroot and the input image (/dev/vdb, ext4, read-only) at /sysroot/run/input, gives the workload
 * tmpfs at /tmp and /run, runs `python3 -I /run/input/workload.py MODE` chrooted there as guest root, and reboots,
 * which ends Firecracker. MODE comes from the kernel command line (S16_MODE). Everything it prints is guest
 * output: the host reads it as untrusted. With S16_MODE=boot it only prints the marker and reboots (the
 * group-restricted /dev/kvm trials). Throwaway spike code.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static void m(const char *src, const char *dst, const char *type, unsigned long fl, const char *data) {
	mkdir(dst, 0755);
	if (mount(src, dst, type, fl, data)) printf("S16 GUEST mount %s on %s failed: %s\n", src, dst, strerror(errno));
}

static void uptime(char *buf, size_t n) {
	int f = open("/proc/uptime", O_RDONLY);
	ssize_t r = f >= 0 ? read(f, buf, n - 1) : -1;
	buf[r > 0 ? r : 0] = 0;
	buf[strcspn(buf, " \n")] = 0;
	if (f >= 0) close(f);
}

int main(void) {
	mkdir("/dev", 0755);
	mount("dev", "/dev", "devtmpfs", 0, NULL);
	int c = open("/dev/console", O_RDWR);
	if (c >= 0) { dup2(c, 0); dup2(c, 1); dup2(c, 2); if (c > 2) close(c); }
	setvbuf(stdout, NULL, _IONBF, 0);
	m("proc", "/proc", "proc", 0, NULL);
	char up[64];
	uptime(up, sizeof up);
	const char *mode = getenv("S16_MODE");
	if (!mode) mode = "main";
	printf("S16 INIT uptime=%s mode=%s\n", up, mode);
	if (strcmp(mode, "boot")) {
		m("/dev/vda", "/sysroot", "squashfs", MS_RDONLY, NULL);
		m("tmp", "/sysroot/tmp", "tmpfs", MS_NOSUID | MS_NODEV, "size=256m");
		m("run", "/sysroot/run", "tmpfs", MS_NOSUID | MS_NODEV, "size=16m");
		m("/dev/vdb", "/sysroot/run/input", "ext4", MS_RDONLY | MS_NOSUID | MS_NODEV, NULL);
		m("proc", "/sysroot/proc", "proc", 0, NULL);
		m("sys", "/sysroot/sys", "sysfs", 0, NULL);
		m("dev", "/sysroot/dev", "devtmpfs", 0, NULL);
		pid_t p = fork();
		if (p == 0) {
			if (chroot("/sysroot") || chdir("/tmp")) { printf("S16 GUEST chroot failed: %s\n", strerror(errno)); _exit(1); }
			/* A fixed environment plus the S16_ values the kernel passed from its command line. */
			extern char **environ;
			char *envp[64] = { "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/tmp", "PYTHONDONTWRITEBYTECODE=1", "LANG=C.UTF-8" };
			int n = 4;
			for (char **e = environ; *e && n < 63; e++)
				if (!strncmp(*e, "S16_", 4)) envp[n++] = *e;
			envp[n] = NULL;
			char *argv[] = { "/usr/bin/python3", "-I", "/run/input/workload.py", (char *)mode, NULL };
			execve(argv[0], argv, envp);
			printf("S16 GUEST exec python3 failed: %s\n", strerror(errno));
			_exit(1);
		}
		int st = 0;
		waitpid(p, &st, 0);
		printf("S16 GUEST workload status=%d\n", st);
	}
	sync();
	reboot(RB_AUTOBOOT);
	for (;;) pause();
}
