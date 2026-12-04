// S08 spike (bn-253y): small helpers shared by the user-space programs. Throwaway.
#ifndef S08_UTIL_H
#define S08_UTIL_H
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define PIN "/sys/fs/bpf/s08"
#define CGROOT "/sys/fs/cgroup/s08"

static inline uint64_t now_ns(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return (uint64_t)t.tv_sec * 1000000000ull + t.tv_nsec;
}

static inline uint64_t rand64(void)
{
	uint64_t v = 0;
	while (!v)
		if (getrandom(&v, sizeof v, 0) != sizeof v)
			abort();
	return v;
}

static uint32_t crc_table[256];
static inline uint32_t crc32_update(uint32_t c, const void *p, size_t n)
{
	if (!crc_table[1])
		for (uint32_t i = 0; i < 256; i++) {
			uint32_t r = i;
			for (int k = 0; k < 8; k++)
				r = r & 1 ? 0xedb88320u ^ (r >> 1) : r >> 1;
			crc_table[i] = r;
		}
	const uint8_t *b = p;
	c = ~c;
	while (n--)
		c = crc_table[(c ^ *b++) & 0xff] ^ (c >> 8);
	return ~c;
}

// The pidfs inode of a live process (the identity the sensor reads from task->thread_pid->ino).
static inline uint64_t pidfs_of(pid_t pid)
{
	int fd = syscall(SYS_pidfd_open, pid, 0);
	struct stat s;
	if (fd < 0)
		return 0;
	uint64_t r = fstat(fd, &s) ? 0 : s.st_ino;
	close(fd);
	return r;
}

static inline int write_str(const char *path, const char *s)
{
	int fd = open(path, O_WRONLY | O_CLOEXEC);
	if (fd < 0)
		return -errno;
	ssize_t n = write(fd, s, strlen(s));
	int e = n < 0 ? -errno : 0;
	close(fd);
	return e;
}

// Reads a small file into buf; returns bytes read or -errno.
static inline int read_str(const char *path, char *buf, size_t sz)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -errno;
	ssize_t n = read(fd, buf, sz - 1);
	int e = errno;
	close(fd);
	if (n < 0)
		return -e;
	buf[n] = 0;
	return n;
}

// 1 if cgroup.events of CGROOT/cg says frozen 1, 0 if frozen 0, -1 on error.
static inline int cg_frozen(const char *cg)
{
	char p[256], b[256];
	snprintf(p, sizeof p, CGROOT "/%s/cgroup.events", cg);
	if (read_str(p, b, sizeof b) < 0)
		return -1;
	char *f = strstr(b, "frozen ");
	return f ? f[7] == '1' : -1;
}
#endif
