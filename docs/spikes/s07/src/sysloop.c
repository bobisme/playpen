// Syscall-heavy unrelated work: per iteration open/write/pread/fstat/close on tmpfs, plus getppid.
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
int main(int argc, char **argv)
{
	long n = argc > 1 ? atol(argv[1]) : 100000;
	char buf[64] = "sysloop-payload", rb[64];
	struct stat st;
	for (long i = 0; i < n; i++) {
		int fd = open("/tmp/sysloop.dat", O_RDWR | O_CREAT, 0644);
		if (fd < 0 || pwrite(fd, buf, 64, 0) != 64 || pread(fd, rb, 64, 0) != 64 || fstat(fd, &st)) return 1;
		close(fd);
		getppid();
	}
	return 0;
}
