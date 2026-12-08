/* The guest's init for the hostile preview (bn-18wd): /sbin/init of the
 * read-only root image, built static by packaging/guest/build-guest.sh.
 *
 * It mounts /proc, /sys, and tmpfs at /tmp and /run (the kernel mounts
 * devtmpfs at /dev), prints "playpen-init: up" on the console, then runs
 * the guest agent from AGENT if the image holds one, reaps every child
 * until the agent ends, prints how it ended, and reboots, which ends
 * Firecracker (`reboot=k` on the command line). Without an agent it says
 * so and reboots. It never execs anything else.
 *
 * Everything the guest prints is guest output: the host reads it as
 * untrusted.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#define AGENT "/usr/libexec/playpen/agent"

__attribute__((format(printf, 1, 2))) static void say(const char *fmt, ...) {
	char line[512];
	va_list ap;
	va_start(ap, fmt);
	int n = vsnprintf(line, sizeof line, fmt, ap);
	va_end(ap);
	if (n < 0)
		return;
	if ((size_t)n >= sizeof line)
		n = sizeof line - 1;
	dprintf(1, "playpen-init: %.*s\n", n, line);
}

static void mnt(const char *src, const char *dst, const char *type, unsigned long flags, const char *data) {
	if (mount(src, dst, type, flags, data) != 0 && errno != EBUSY)
		say("mount %s failed: %s", dst, strerror(errno));
}

__attribute__((noreturn)) static void end(void) {
	/* The console is a serial port: let what was written reach the host
	 * before the reboot's own message, which would cut into it. */
	tcdrain(1);
	sync();
	reboot(RB_AUTOBOOT);
	say("reboot failed: %s", strerror(errno));
	for (;;)
		pause();
}

int main(void) {
	int c = open("/dev/console", O_RDWR | O_CLOEXEC);
	if (c >= 0) {
		dup2(c, 0);
		dup2(c, 1);
		dup2(c, 2);
		if (c > 2)
			close(c);
	}
	if (getpid() != 1) {
		say("not PID 1; refusing to run");
		return 1;
	}
	umask(022);
	mnt("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);
	mnt("sys", "/sys", "sysfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);
	mnt("tmp", "/tmp", "tmpfs", MS_NOSUID | MS_NODEV, "mode=1777");
	mnt("run", "/run", "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755");
	say("up");

	if (access(AGENT, X_OK) != 0) {
		say("no agent at %s (%s); nothing to run", AGENT, strerror(errno));
		end();
	}
	pid_t agent = fork();
	if (agent < 0) {
		say("fork failed: %s", strerror(errno));
		end();
	}
	if (agent == 0) {
		char *argv[] = { AGENT, NULL };
		char *envp[] = { "PATH=/usr/sbin:/usr/bin", "HOME=/tmp", "LANG=C.UTF-8",
				 "PYTHONDONTWRITEBYTECODE=1", NULL };
		if (chdir("/tmp") != 0)
			_exit(126);
		execve(AGENT, argv, envp);
		say("exec %s failed: %s", AGENT, strerror(errno));
		_exit(127);
	}
	for (;;) {
		int status = 0;
		pid_t p = wait(&status);
		if (p < 0 && errno == EINTR)
			continue;
		if (p < 0) {
			say("wait failed: %s", strerror(errno));
			break;
		}
		if (p != agent)
			continue;
		if (WIFEXITED(status))
			say("agent exited %d", WEXITSTATUS(status));
		else
			say("agent killed by signal %d", WTERMSIG(status));
		break;
	}
	end();
}
