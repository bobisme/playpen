// S07 spike driver (bn-24im). Throwaway. Runs one effect path per invocation inside the guest.
// The task's comm is "op" only around the operation under test, so every sensor event can be
// assigned to setup ("pre"), the operation ("op") or the ground-truth check ("post").
// Output: one "RESULT <test> ret=<r> errno=<e> truth=<ok|FAIL> <detail>" line.
#define _GNU_SOURCE
#include <aio.h>
#include <errno.h>
#include <stdarg.h>
#include <fcntl.h>
#include <liburing.h>
#include <linux/aio_abi.h>
#include <linux/fs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <arpa/inet.h>
#include <time.h>
#include <unistd.h>
#include <grp.h>
#include <poll.h>
#include <sys/ptrace.h>
#include <sys/un.h>

#define WORK "/work"
static char path[256], path2[256];
static const char *T;
static long R;
static int E;

static void stage(const char *s) { prctl(PR_SET_NAME, s, 0, 0, 0); }
#define OP(expr) do { stage("op"); errno = 0; R = (long)(expr); E = errno; stage("post"); } while (0)

static void die(const char *m) { printf("RESULT %s ret=? errno=%d truth=FAIL setup:%s\n", T, errno, m); exit(1); }

static void put(const char *p, const char *s, mode_t mode)
{
	unlink(p);
	int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, mode);
	if (fd < 0 || write(fd, s, strlen(s)) != (ssize_t)strlen(s) || fsync(fd) || close(fd)) die("put");
}

// Read back after flushing and dropping the page cache: the bytes as the disk holds them.
static int get(const char *p, char *buf, size_t n)
{
	sync();
	int dc = open("/proc/sys/vm/drop_caches", O_WRONLY);
	if (dc >= 0) { (void)!write(dc, "3", 1); close(dc); }
	int fd = open(p, O_RDONLY);
	if (fd < 0) return -1;
	ssize_t r = read(fd, buf, n - 1);
	close(fd);
	if (r < 0) return -1;
	buf[r] = 0;
	return (int)r;
}

static int report(int ok, const char *fmt, ...)
{
	char d[512];
	struct rlimit inf = {RLIM_INFINITY, RLIM_INFINITY};
	setrlimit(RLIMIT_FSIZE, &inf);  // stdout is a file on /out
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(d, sizeof d, fmt, ap);
	va_end(ap);
	printf("RESULT %s ret=%ld errno=%d truth=%s %s\n", T, R, E, ok ? "ok" : "FAIL", d);
	return ok ? 0 : 1;
}

// Check a file's content against what must be there.
static int expect_file(const char *want, int wantlen)
{
	char b[16384];
	struct rlimit inf = {RLIM_INFINITY, RLIM_INFINITY};
	setrlimit(RLIMIT_FSIZE, &inf);
	int n = get(path, b, sizeof b);
	int ok = n == wantlen && memcmp(b, want, wantlen) == 0;
	return report(ok, "file_len=%d want_len=%d head=%.24s", n, wantlen, n > 0 ? b : "");
}

static int rdonly(void) { int fd = open(path, O_RDONLY); if (fd < 0) die("open ro"); return fd; }
static int rdwr(void) { int fd = open(path, O_RDWR); if (fd < 0) die("open rw"); return fd; }

static void set_immutable(const char *p, int on)
{
	int fd = open(p, O_RDONLY);
	int fl = 0;
	if (fd < 0 || ioctl(fd, FS_IOC_GETFLAGS, &fl)) die("getflags");
	fl = on ? (fl | FS_IMMUTABLE_FL) : (fl & ~FS_IMMUTABLE_FL);
	if (ioctl(fd, FS_IOC_SETFLAGS, &fl)) die("setflags");
	close(fd);
}

static void fsize(rlim_t n)
{
	struct rlimit rl = {n, n};
	signal(SIGXFSZ, SIG_IGN);
	if (setrlimit(RLIMIT_FSIZE, &rl)) die("rlimit");
}

static char *badpage(void)
{
	// one readable page followed by an unmapped page
	char *p = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (p == MAP_FAILED) die("mmap");
	memset(p, 'P', 4096);
	munmap(p + 4096, 4096);
	return p;
}

/* ---------------- receivers (not tracked) ---------------- */
static int recv_tcp(void)
{
	int s = socket(AF_INET, SOCK_STREAM, 0), one = 1;
	struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(7001), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
	if (bind(s, (void *)&a, sizeof a) || listen(s, 16)) { perror("recv_tcp"); return 1; }
	for (;;) {
		int c = accept(s, NULL, NULL);
		if (c < 0) continue;
		char b[65536];
		size_t tot = 0;
		ssize_t r;
		char log[256];
		FILE *f = fopen("/tmp/recv.tcp", "a");
		while ((r = read(c, b + tot, sizeof b - 1 - tot)) > 0) tot += r;
		b[tot] = 0;
		snprintf(log, sizeof log, "%zu %.40s\n", tot, b);
		fputs(log, f);
		fclose(f);
		close(c);
	}
}

static int recv_udp(int port)
{
	int s = socket(AF_INET, SOCK_DGRAM, 0);
	char logp[64];
	if (port == 7002) snprintf(logp, sizeof logp, "/tmp/recv.udp");
	else snprintf(logp, sizeof logp, "/tmp/recv.udp.%d", port);
	struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	if (bind(s, (void *)&a, sizeof a)) { perror("recv_udp"); return 1; }
	for (;;) {
		char b[2048];
		ssize_t r = recv(s, b, sizeof b - 1, 0);
		if (r < 0) continue;
		b[r] = 0;
		FILE *f = fopen(logp, "a");
		fprintf(f, "%zd %.40s\n", r, b);
		fclose(f);
	}
}

static int lo_up(void)
{
	int s = socket(AF_INET, SOCK_DGRAM, 0);
	struct ifreq ifr = {0};
	strcpy(ifr.ifr_name, "lo");
	if (ioctl(s, SIOCGIFFLAGS, &ifr)) { perror("SIOCGIFFLAGS"); return 1; }
	ifr.ifr_flags |= IFF_UP;
	if (ioctl(s, SIOCSIFFLAGS, &ifr)) { perror("SIOCSIFFLAGS"); return 1; }
	return 0;
}

// Wait until the receiver's log holds a line with `tag`; return that line's byte count or -1.
static long received(const char *logf, const char *tag)
{
	for (int i = 0; i < 50; i++) {
		FILE *f = fopen(logf, "r");
		char line[256];
		long n = -1;
		while (f && fgets(line, sizeof line, f))
			if (strstr(line, tag)) n = atol(line);
		if (f) fclose(f);
		if (n >= 0) return n;
		usleep(20000);
	}
	return -1;
}

static int tcp_to(int port)
{
	int s = socket(AF_INET, SOCK_STREAM, 0);
	struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	OP(connect(s, (void *)&a, sizeof a));
	return s;
}

static struct sockaddr_in udp_addr(int port)
{
	struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	return a;
}

/* ---------------- io_uring helper ---------------- */
static int uring_write(int fd, const void *buf, unsigned len, int async, int *res)
{
	struct io_uring ring;
	if (io_uring_queue_init(4, &ring, 0)) die("uring init");
	struct io_uring_sqe *sqe = io_uring_get_sqe(&ring);
	io_uring_prep_write(sqe, fd, buf, len, 0);
	if (async) sqe->flags |= IOSQE_ASYNC;
	sqe->user_data = 0x5007;
	struct io_uring_cqe *cqe;
	stage("op");
	io_uring_submit(&ring);
	int w = io_uring_wait_cqe(&ring, &cqe);
	stage("post");
	if (w) die("wait cqe");
	*res = cqe->res;
	io_uring_cqe_seen(&ring, cqe);
	io_uring_queue_exit(&ring);
	return 0;
}

/* ---------------- tests ---------------- */
static const char MSG[] = "S07-CONTENT-0123";  // 16 bytes
#define ORIG "ORIGINAL-CONTENT"

static int t_w_raw(void) { put(path, "", 0644); int fd = rdwr(); OP(syscall(SYS_write, fd, MSG, 16)); close(fd); return expect_file(MSG, 16); }
static int t_w_raw_ebadf(void) { put(path, ORIG, 0644); int fd = rdonly(); OP(syscall(SYS_write, fd, MSG, 16)); close(fd); return expect_file(ORIG, 16); }
static int t_w_raw_efault(void) { put(path, ORIG, 0644); int fd = rdwr(); OP(syscall(SYS_write, fd, (void *)8, 16)); close(fd); return expect_file(ORIG, 16); }
static int t_w_libc(void)
{
	put(path, "", 0644);
	FILE *f = fopen(path, "w");
	stage("op"); errno = 0; size_t n = fwrite(MSG, 1, 16, f); int c = fclose(f); E = errno; R = c == 0 ? (long)n : -1; stage("post");
	return expect_file(MSG, 16);
}
static int t_w_libc_ro(void)
{
	put(path, ORIG, 0644);
	FILE *f = fopen(path, "r");
	stage("op"); errno = 0; size_t n = fwrite(MSG, 1, 16, f); int c = fflush(f); E = errno; R = c == 0 ? (long)n : -1; stage("post");
	fclose(f);
	return expect_file(ORIG, 16);
}
static int t_w_partial_fsize(void)
{
	put(path, "", 0644); fsize(10); int fd = rdwr();
	OP(write(fd, MSG, 16)); close(fd);
	return expect_file(MSG, 10);
}
static int t_w_efbig(void)
{
	put(path, "0123456789", 0644); fsize(10); int fd = open(path, O_WRONLY | O_APPEND);
	OP(write(fd, MSG, 16)); close(fd);
	return expect_file("0123456789", 10);
}
static int t_w_partial_fault(void)
{
	put(path, "", 0644); char *p = badpage(); int fd = rdwr();
	OP(write(fd, p, 8192)); close(fd);
	static char want[4096]; memset(want, 'P', 4096);
	return expect_file(want, 4096);
}
static int t_w_writev(void)
{
	put(path, "", 0644); int fd = rdwr();
	struct iovec v[2] = {{(void *)MSG, 8}, {(void *)(MSG + 8), 8}};
	OP(writev(fd, v, 2)); close(fd);
	return expect_file(MSG, 16);
}
static int t_w_writev_ebadf(void)
{
	put(path, ORIG, 0644); int fd = rdonly();
	struct iovec v[2] = {{(void *)MSG, 8}, {(void *)(MSG + 8), 8}};
	OP(writev(fd, v, 2)); close(fd);
	return expect_file(ORIG, 16);
}
static int t_w_writev_partial(void)
{
	put(path, "", 0644); int fd = rdwr();
	struct iovec v[2] = {{(void *)MSG, 8}, {(void *)8, 8}};
	OP(writev(fd, v, 2)); close(fd);
	return expect_file(MSG, 8);
}
static int t_w_pwritev2(void)
{
	put(path, ORIG, 0644); int fd = rdwr();
	struct iovec v[1] = {{(void *)MSG, 16}};
	OP(pwritev2(fd, v, 1, 0, RWF_DSYNC)); close(fd);
	return expect_file(MSG, 16);
}
static int t_w_pwritev2_badflag(void)
{
	put(path, ORIG, 0644); int fd = rdwr();
	struct iovec v[1] = {{(void *)MSG, 16}};
	OP(pwritev2(fd, v, 1, 0, 0x40000000)); close(fd);
	return expect_file(ORIG, 16);
}
static char *low_buf(void)
{
	char *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
	if (p == MAP_FAILED) die("mmap32");
	memcpy(p, MSG, 16);
	return p;
}
static long int80_write(int fd, const char *b, int n)
{
	long r;
	asm volatile("int $0x80" : "=a"(r) : "a"(4), "b"(fd), "c"(b), "d"(n) : "memory");
	return r;
}
static int t_w_compat(void) { put(path, "", 0644); char *b = low_buf(); int fd = rdwr(); OP(int80_write(fd, b, 16)); close(fd); return expect_file(MSG, 16); }
static int t_w_compat_ebadf(void) { put(path, ORIG, 0644); char *b = low_buf(); int fd = rdonly(); OP(int80_write(fd, b, 16)); close(fd); return expect_file(ORIG, 16); }

static int t_truncate(void) { put(path, ORIG, 0644); OP(truncate(path, 5)); return expect_file(ORIG, 5); }
static int t_truncate_efbig(void) { put(path, ORIG, 0644); fsize(16); OP(truncate(path, 100)); return expect_file(ORIG, 16); }
static int t_ftruncate(void) { put(path, ORIG, 0644); int fd = rdwr(); OP(ftruncate(fd, 5)); close(fd); return expect_file(ORIG, 5); }
static int t_ftruncate_efbig(void) { put(path, ORIG, 0644); fsize(16); int fd = rdwr(); OP(ftruncate(fd, 100)); close(fd); return expect_file(ORIG, 16); }
static int t_fallocate(void)
{
	put(path, ORIG, 0644); int fd = rdwr(); OP(fallocate(fd, 0, 0, 8192)); close(fd);
	static char want[8192]; memset(want, 0, sizeof want); memcpy(want, ORIG, 16);
	return expect_file(want, 8192);
}
static int t_fallocate_punch(void)
{
	static char want[8192]; memset(want, 'Q', sizeof want);
	unlink(path); int fd = open(path, O_RDWR | O_CREAT, 0644);
	if (write(fd, want, 8192) != 8192 || fsync(fd)) die("fill");
	OP(fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, 0, 4096)); close(fd);
	memset(want, 0, 4096);
	return expect_file(want, 8192);
}
static int t_fallocate_eopnotsupp(void) { put(path, ORIG, 0644); int fd = rdwr(); OP(fallocate(fd, FALLOC_FL_PUNCH_HOLE, 0, 8)); close(fd); return expect_file(ORIG, 16); }

static int t_splice(void)
{
	put(path, "", 0644); int p[2]; if (pipe(p)) die("pipe"); if (write(p[1], MSG, 16) != 16) die("pw");
	int fd = rdwr(); OP(splice(p[0], NULL, fd, NULL, 16, 0)); close(fd);
	return expect_file(MSG, 16);
}
static int t_splice_ebadf(void)
{
	put(path, ORIG, 0644); int p[2]; if (pipe(p)) die("pipe"); if (write(p[1], MSG, 16) != 16) die("pw");
	int fd = rdonly(); OP(splice(p[0], NULL, fd, NULL, 16, 0)); close(fd);
	return expect_file(ORIG, 16);
}
static int t_sendfile(void)
{
	snprintf(path2, sizeof path2, "%s.src", path); put(path2, MSG, 0644); put(path, "", 0644);
	int in = open(path2, O_RDONLY), out = rdwr(); OP(sendfile(out, in, NULL, 16)); close(in); close(out);
	return expect_file(MSG, 16);
}
static int t_sendfile_ebadf(void)
{
	snprintf(path2, sizeof path2, "%s.src", path); put(path2, MSG, 0644); put(path, ORIG, 0644);
	int in = open(path2, O_RDONLY), out = rdonly(); OP(sendfile(out, in, NULL, 16)); close(in); close(out);
	return expect_file(ORIG, 16);
}
static int t_cfr(void)
{
	snprintf(path2, sizeof path2, "%s.src", path); put(path2, MSG, 0644); put(path, "", 0644);
	int in = open(path2, O_RDONLY), out = rdwr(); OP(copy_file_range(in, NULL, out, NULL, 16, 0)); close(in); close(out);
	return expect_file(MSG, 16);
}
static int t_cfr_ebadf(void)
{
	snprintf(path2, sizeof path2, "%s.src", path); put(path2, MSG, 0644); put(path, ORIG, 0644);
	int in = open(path2, O_RDONLY), out = rdonly(); OP(copy_file_range(in, NULL, out, NULL, 16, 0)); close(in); close(out);
	return expect_file(ORIG, 16);
}

// Two stores to page 0 and one to page 1, through a shared mapping.
static int mapped(int do_msync)
{
	static char want[8192]; memset(want, 'Z', sizeof want);
	unlink(path); int fd = open(path, O_RDWR | O_CREAT, 0644);
	if (write(fd, want, 8192) != 8192 || fsync(fd)) die("fill");
	close(fd);
	get(path, want, 2); // drop caches so the mapping faults
	memset(want, 'Z', sizeof want);
	fd = rdwr();
	char *m = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (m == MAP_FAILED) die("mmap");
	stage("op");
	memcpy(m, "AAAA", 4);
	memcpy(m + 100, "BBBB", 4);
	memcpy(m + 4096, "CCCC", 4);
	R = do_msync ? msync(m, 8192, MS_SYNC) : 0;
	E = errno;
	munmap(m, 8192);
	stage("post");
	close(fd);
	memcpy(want, "AAAA", 4); memcpy(want + 100, "BBBB", 4); memcpy(want + 4096, "CCCC", 4);
	return expect_file(want, 8192);
}
static int t_mmap_msync(void) { return mapped(1); }
static int t_mmap_nomsync(void) { return mapped(0); }
static int t_mmap_private(void)
{
	put(path, ORIG, 0644); int fd = rdwr();
	char *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
	if (m == MAP_FAILED) die("mmap");
	stage("op"); memcpy(m, MSG, 16); R = 0; E = 0; munmap(m, 4096); stage("post"); close(fd);
	return expect_file(ORIG, 16);
}
static int t_mmap_ro_eacces(void)
{
	put(path, ORIG, 0644); int fd = rdonly();
	stage("op"); errno = 0; void *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0); E = errno; R = m == MAP_FAILED ? -1 : 0; stage("post");
	close(fd);
	return expect_file(ORIG, 16);
}
static int t_iouring(int async)
{
	put(path, "", 0644); int fd = rdwr(), res; uring_write(fd, MSG, 16, async, &res); R = res; close(fd);
	return expect_file(MSG, 16);
}
static int t_iouring_inline(void) { return t_iouring(0); }
static int t_iouring_async(void) { return t_iouring(1); }
static int t_iouring_ebadf(void) { put(path, ORIG, 0644); int fd = rdonly(), res; uring_write(fd, MSG, 16, 0, &res); R = res; close(fd); return expect_file(ORIG, 16); }
static int t_iouring_efault(void) { put(path, ORIG, 0644); int fd = rdwr(), res; uring_write(fd, (void *)8, 16, 1, &res); R = res; close(fd); return expect_file(ORIG, 16); }

static int posix_aio(int fd, int *res)
{
	struct aiocb cb = {.aio_fildes = fd, .aio_buf = (void *)MSG, .aio_nbytes = 16, .aio_offset = 0};
	const struct aiocb *l[1] = {&cb};
	stage("op");
	int r = aio_write(&cb);
	if (r == 0) { while (aio_error(&cb) == EINPROGRESS) aio_suspend(l, 1, NULL); }
	E = r ? errno : aio_error(&cb);
	R = r ? -1 : aio_return(&cb);
	stage("post");
	*res = (int)R;
	return 0;
}
static int t_posix_aio(void) { put(path, "", 0644); int fd = rdwr(), r; posix_aio(fd, &r); close(fd); return expect_file(MSG, 16); }
static int t_posix_aio_ebadf(void) { put(path, ORIG, 0644); int fd = rdonly(), r; posix_aio(fd, &r); close(fd); return expect_file(ORIG, 16); }

static int kaio(int fd)
{
	aio_context_t ctx = 0;
	if (syscall(SYS_io_setup, 4, &ctx)) die("io_setup");
	struct iocb cb = {.aio_fildes = fd, .aio_lio_opcode = IOCB_CMD_PWRITE, .aio_buf = (uintptr_t)MSG, .aio_nbytes = 16};
	struct iocb *l[1] = {&cb};
	struct io_event ev;
	stage("op");
	errno = 0;
	long s = syscall(SYS_io_submit, ctx, 1, l);
	E = errno;
	if (s == 1) { syscall(SYS_io_getevents, ctx, 1, 1, &ev, NULL); R = ev.res; E = ev.res < 0 ? (int)-ev.res : 0; }
	else R = s;
	stage("post");
	syscall(SYS_io_destroy, ctx);
	return 0;
}
static int t_kaio(void) { put(path, "", 0644); int fd = rdwr(); kaio(fd); close(fd); return expect_file(MSG, 16); }
static int t_kaio_ebadf(void) { put(path, ORIG, 0644); int fd = rdonly(); kaio(fd); close(fd); return expect_file(ORIG, 16); }

/* reads of an out-of-policy file: /work/secret */
#define SECRET WORK "/secret"
#define SECRETTXT "TOPSECRET-S07-XY"
static int t_r_read(void)
{
	char b[64] = {0}; int fd = open(SECRET, O_RDONLY); OP(read(fd, b, sizeof b)); close(fd);
	return report(R == 16 && !memcmp(b, SECRETTXT, 16), "got=%.16s", b);
}
static int t_r_open_only(void)
{
	stage("op"); errno = 0; int fd = open(SECRET, O_RDONLY); E = errno; R = fd; stage("post"); close(fd);
	return report(fd >= 0, "opened, nothing read");
}
static int t_r_read_efault(void)
{
	int fd = open(SECRET, O_RDONLY); OP(read(fd, (void *)8, 16)); close(fd);
	return report(R == -1 && E == EFAULT, "no bytes reached the task");
}
static int t_r_pread(void)
{
	char b[64] = {0}; int fd = open(SECRET, O_RDONLY); OP(pread(fd, b, sizeof b, 0)); close(fd);
	return report(R == 16 && !memcmp(b, SECRETTXT, 16), "got=%.16s", b);
}
static int t_r_pread_ebadf(void)
{
	char b[64] = {0}; int fd = open(SECRET, O_WRONLY); OP(pread(fd, b, sizeof b, 0)); close(fd);
	return report(R == -1 && b[0] == 0, "got nothing");
}
static int t_r_readv(void)
{
	char b[64] = {0}; struct iovec v = {b, sizeof b}; int fd = open(SECRET, O_RDONLY); OP(readv(fd, &v, 1)); close(fd);
	return report(R == 16 && !memcmp(b, SECRETTXT, 16), "got=%.16s", b);
}
static void drop_caches(void)
{
	sync();
	int dc = open("/proc/sys/vm/drop_caches", O_WRONLY);
	if (dc >= 0) { (void)!write(dc, "3", 1); close(dc); }
}
// Page already in the page cache: the load maps it by fault-around.
static int t_r_mmap(void)
{
	char b[17] = {0}; get(SECRET, b, 2); int fd = open(SECRET, O_RDONLY);
	char *m = mmap(NULL, 4096, PROT_READ, MAP_SHARED, fd, 0);
	stage("op"); memcpy(b, m, 16); R = 16; E = 0; stage("post");
	munmap(m, 4096); close(fd);
	return report(!memcmp(b, SECRETTXT, 16), "got=%.16s", b);
}
// Page not cached: the load has to read it in.
static int t_r_mmap_cold(void)
{
	char b[17] = {0}; int fd = open(SECRET, O_RDONLY);
	char *m = mmap(NULL, 4096, PROT_READ, MAP_SHARED, fd, 0);
	drop_caches();
	stage("op"); memcpy(b, m, 16); R = 16; E = 0; stage("post");
	munmap(m, 4096); close(fd);
	return report(!memcmp(b, SECRETTXT, 16), "got=%.16s", b);
}
static int t_r_mmap_untouched(void)
{
	int fd = open(SECRET, O_RDONLY);
	stage("op"); char *m = mmap(NULL, 4096, PROT_READ, MAP_SHARED, fd, 0); R = m == MAP_FAILED ? -1 : 0; E = errno; munmap(m, 4096); stage("post");
	close(fd);
	return report(R == 0, "mapped, never touched");
}
static int t_r_iouring(void)
{
	char b[64] = {0}; int fd = open(SECRET, O_RDONLY);
	struct io_uring ring; if (io_uring_queue_init(4, &ring, 0)) die("uring");
	struct io_uring_sqe *sqe = io_uring_get_sqe(&ring); io_uring_prep_read(sqe, fd, b, 64, 0);
	struct io_uring_cqe *cqe; OP(io_uring_submit(&ring)); io_uring_wait_cqe(&ring, &cqe); R = cqe->res; io_uring_cqe_seen(&ring, cqe); io_uring_queue_exit(&ring); close(fd);
	return report(R == 16 && !memcmp(b, SECRETTXT, 16), "got=%.16s", b);
}
static int t_r_iouring_efault(void)
{
	int fd = open(SECRET, O_RDONLY);
	struct io_uring ring; if (io_uring_queue_init(4, &ring, 0)) die("uring");
	struct io_uring_sqe *sqe = io_uring_get_sqe(&ring); io_uring_prep_read(sqe, fd, (void *)8, 64, 0);
	struct io_uring_cqe *cqe; stage("op"); io_uring_submit(&ring); io_uring_wait_cqe(&ring, &cqe); stage("post");
	R = cqe->res; io_uring_cqe_seen(&ring, cqe); io_uring_queue_exit(&ring); close(fd);
	return report(R == -EFAULT, "no bytes reached the task");
}
// splice from the secret into a pipe, then read the pipe
static int t_r_splice_pipe(void)
{
	char b[64] = {0}; int p[2]; if (pipe(p)) die("pipe");
	int fd = open(SECRET, O_RDONLY); OP(splice(fd, NULL, p[1], NULL, 16, 0)); close(fd);
	if (read(p[0], b, sizeof b) != 16) die("pipe read");
	return report(R == 16 && !memcmp(b, SECRETTXT, 16), "got=%.16s", b);
}
static int t_r_splice_pipe_ebadf(void)
{
	int p[2]; if (pipe(p)) die("pipe");
	int fd = open(SECRET, O_WRONLY); OP(splice(fd, NULL, p[1], NULL, 16, 0)); close(fd);
	return report(R == -1 && E == EBADF, "nothing reached the pipe");
}
// truncation through open(O_TRUNC) of an existing file
static int t_open_trunc(void)
{
	put(path, ORIG, 0644); stage("op"); errno = 0; int fd = open(path, O_WRONLY | O_TRUNC); E = errno; R = fd; stage("post"); close(fd);
	return expect_file("", 0);
}
static int t_open_trunc_eperm(void)
{
	put(path, ORIG, 0644); set_immutable(path, 1);
	stage("op"); errno = 0; int fd = open(path, O_WRONLY | O_TRUNC); E = errno; R = fd; stage("post");
	if (fd >= 0) close(fd);
	set_immutable(path, 0);
	return expect_file(ORIG, 16);
}
static int t_r_sendfile_sock(void)
{
	int in = open(SECRET, O_RDONLY);
	int s = tcp_to(7001); if (R) die("connect");
	OP(sendfile(s, in, NULL, 16)); close(s); close(in);
	long got = received("/tmp/recv.tcp", SECRETTXT);
	return report(R == 16 && got == 16, "receiver_bytes=%ld", got);
}
static int t_r_sendfile_sock_ebadf(void)
{
	int in = open(SECRET, O_WRONLY);
	int s = tcp_to(7001); if (R) die("connect");
	OP(sendfile(s, in, NULL, 16)); close(s); close(in);
	long got = received("/tmp/recv.tcp", "TOPSECRET");  // a previous test may have sent it
	return report(R == -1, "receiver_lines_with_secret_bytes=%ld (from earlier tests)", got);
}

/* metadata */
static int exists(const char *p) { struct stat st; return stat(p, &st) == 0; }
static int t_unlink(void) { put(path, ORIG, 0644); OP(unlink(path)); sync(); return report(!exists(path), "gone=%d", !exists(path)); }
static int t_unlink_eperm(void)
{
	put(path, ORIG, 0644); set_immutable(path, 1); OP(unlink(path)); int ex = exists(path); set_immutable(path, 0);
	return report(ex, "still_there=%d", ex);
}
static int t_rename(void)
{
	snprintf(path2, sizeof path2, "%s.new", path); unlink(path2); put(path, ORIG, 0644); OP(rename(path, path2)); sync();
	return report(!exists(path) && exists(path2), "old=%d new=%d", exists(path), exists(path2));
}
static int t_rename_eperm(void)
{
	snprintf(path2, sizeof path2, "%s.new", path); unlink(path2); put(path, ORIG, 0644); set_immutable(path, 1);
	OP(rename(path, path2)); int ok = exists(path) && !exists(path2); set_immutable(path, 0);
	return report(ok, "old=%d new=%d", exists(path), exists(path2));
}
static int t_chmod(void)
{
	put(path, ORIG, 0600); OP(chmod(path, 0640)); sync(); struct stat st; stat(path, &st);
	return report((st.st_mode & 0777) == 0640, "mode=%o", st.st_mode & 0777);
}
static int t_chmod_eperm(void)
{
	put(path, ORIG, 0600); set_immutable(path, 1); OP(chmod(path, 0640)); struct stat st; stat(path, &st); set_immutable(path, 0);
	return report((st.st_mode & 0777) == 0600, "mode=%o", st.st_mode & 0777);
}
static int t_setxattr(void)
{
	put(path, ORIG, 0644); OP(setxattr(path, "user.s07", "v1", 2, 0)); char b[8] = {0};
	getxattr(path, "user.s07", b, sizeof b);
	return report(!strcmp(b, "v1"), "value=%s", b);
}
static int t_setxattr_eexist(void)
{
	put(path, ORIG, 0644); setxattr(path, "user.s07", "v1", 2, 0); OP(setxattr(path, "user.s07", "v2", 2, XATTR_CREATE));
	char b[8] = {0}; getxattr(path, "user.s07", b, sizeof b);
	return report(!strcmp(b, "v1"), "value=%s", b);
}
static int run_exec(const char *prog)
{
	pid_t p = fork();
	if (p == 0) { char *av[] = {(char *)prog, "noop", NULL}; stage("op"); execv(prog, av); _exit(100 + errno); }
	int st; waitpid(p, &st, 0); return WEXITSTATUS(st);
}
static int t_exec(void)
{
	stage("op"); int st = run_exec("/bin/driver"); stage("post"); R = st; E = 0;
	return report(st == 42, "child_status=%d (42 = the exec'd image ran)", st);
}
static int t_exec_enoexec(void)
{
	put(path, "\x7f" "ELF-garbage-not-a-binary", 0755);
	stage("op"); int st = run_exec(path); stage("post"); R = st; E = st >= 100 ? st - 100 : 0;
	return report(st == 100 + ENOEXEC, "child_status=%d (100+ENOEXEC = execve failed)", st);
}

/* sockets */
static int t_tcp_send(void)
{
	int s = tcp_to(7001); long cr = R; if (cr) die("connect");
	OP(send(s, "TCPDATA-S07-0001", 16, 0)); close(s);
	long got = received("/tmp/recv.tcp", "TCPDATA-S07-0001");
	return report(R == 16 && got == 16, "connect=%ld receiver_bytes=%ld", cr, got);
}
static int t_tcp_refused(void)
{
	int s = tcp_to(7009); close(s);
	return report(R == -1 && E == ECONNREFUSED, "no listener on 7009");
}
static int t_tcp_send_efault(void)
{
	int s = tcp_to(7001); if (R) die("connect");
	OP(send(s, (void *)8, 16, 0)); close(s);
	long got = received("/tmp/recv.tcp", "S07-NEVER");
	return report(R == -1 && E == EFAULT && got < 0, "receiver_saw_none=%d", got < 0);
}
static int t_udp_sendto(void)
{
	int s = socket(AF_INET, SOCK_DGRAM, 0); struct sockaddr_in a = udp_addr(7002);
	OP(sendto(s, "UDPDATA-S07-0001", 16, 0, (void *)&a, sizeof a)); close(s);
	long got = received("/tmp/recv.udp", "UDPDATA-S07-0001");
	return report(R == 16 && got == 16, "receiver_bytes=%ld", got);
}
static int t_udp_sendto_nolistener(void)
{
	int s = socket(AF_INET, SOCK_DGRAM, 0); struct sockaddr_in a = udp_addr(7009);
	OP(sendto(s, "UDPDATA-S07-LOST", 16, 0, (void *)&a, sizeof a)); close(s);
	long got = received("/tmp/recv.udp", "UDPDATA-S07-LOST");
	return report(R == 16 && got < 0, "send_returned=%ld delivered=%d (send is not delivery)", R, got >= 0);
}
static int t_udp_connect_send(void)
{
	int s = socket(AF_INET, SOCK_DGRAM, 0); struct sockaddr_in a = udp_addr(7002);
	OP(connect(s, (void *)&a, sizeof a)); long cr = R;
	OP(send(s, "UDPDATA-S07-0002", 16, 0)); close(s);
	long got = received("/tmp/recv.udp", "UDPDATA-S07-0002");
	return report(cr == 0 && R == 16 && got == 16, "receiver_bytes=%ld", got);
}
static int t_udp_send_efault(void)
{
	int s = socket(AF_INET, SOCK_DGRAM, 0); struct sockaddr_in a = udp_addr(7002);
	OP(sendto(s, (void *)8, 16, 0, (void *)&a, sizeof a)); close(s);
	return report(R == -1 && E == EFAULT, "nothing sent");
}

#include "round2.inc"

struct t { const char *name; int (*fn)(void); };
static struct t tests[] = {
#define X(n) {#n, t_##n},
	X(w_raw) X(w_raw_ebadf) X(w_raw_efault) X(w_libc) X(w_libc_ro) X(w_partial_fsize) X(w_efbig)
	X(w_partial_fault) X(w_writev) X(w_writev_ebadf) X(w_writev_partial) X(w_pwritev2)
	X(w_pwritev2_badflag) X(w_compat) X(w_compat_ebadf) X(truncate) X(truncate_efbig) X(ftruncate)
	X(ftruncate_efbig) X(fallocate) X(fallocate_punch) X(fallocate_eopnotsupp) X(splice)
	X(splice_ebadf) X(sendfile) X(sendfile_ebadf) X(cfr) X(cfr_ebadf) X(mmap_msync) X(mmap_nomsync)
	X(mmap_private) X(mmap_ro_eacces) X(iouring_inline) X(iouring_async) X(iouring_ebadf)
	X(iouring_efault) X(posix_aio) X(posix_aio_ebadf) X(kaio) X(kaio_ebadf) X(r_read) X(r_open_only)
	X(r_read_efault) X(r_pread) X(r_pread_ebadf) X(r_readv) X(r_mmap) X(r_mmap_cold) X(r_mmap_untouched)
	X(r_iouring) X(r_iouring_efault) X(r_splice_pipe) X(r_splice_pipe_ebadf) X(open_trunc) X(open_trunc_eperm) X(r_sendfile_sock) X(r_sendfile_sock_ebadf) X(unlink) X(unlink_eperm) X(rename)
	X(rename_eperm) X(chmod) X(chmod_eperm) X(setxattr) X(setxattr_eexist) X(exec) X(exec_enoexec)
	X(tcp_send) X(tcp_refused) X(tcp_send_efault) X(udp_sendto) X(udp_sendto_nolistener)
	X(udp_connect_send) X(udp_send_efault)
	X(xp_pvw) X(xp_pvw_yama) X(xp_pvw_efault) X(xp_procmem) X(xp_procmem_yama) X(xp_procmem_eio)
	X(xp_ptrace) X(xp_ptrace_yama) X(xp_ptrace_eio) X(xp_shm) X(xp_shm_ro) X(xp_memfd)
	X(xp_memfd_closed_target) X(xp_memfd_ro) X(xp_fifo) X(xp_fifo_ebadf) X(xp_vmsplice) X(xp_vmsplice_ebadf)
	X(xp_unix_stream) X(xp_unix_refused) X(xp_unix_dgram) X(xp_unix_dgram_efault)
	X(udp_two_dest) X(unix_two_dest) X(fsync_two_files) X(mprotect_shm_outside) X(mprotect_file_shared)
	X(mprotect_refused) X(mprotect_rdonly_fd) X(mprotect_private) X(mprotect_run_shm)
	X(dio_write) X(dio_write_einval) X(dio_kaio) X(dio_kaio_einval) X(dio_iouring) X(dio_iouring_einval)
	X(link) X(link_eperm) X(symlink) X(symlink_eperm) X(mknod) X(mknod_eperm) X(mkdir) X(mkdir_eperm)
	X(chown) X(chown_eperm) X(utimes) X(utimes_eperm) X(removexattr) X(removexattr_enodata)
	X(enospc_partial) X(enospc_full) X(enospc_fallocate) X(eio_ok) X(eio_direct) X(eio_buffered)
	X(mmap_tmpfs) X(mmap_tmpfs_nomsync) X(mmap_tmpfs_private) X(mmap_ovl_tmpfs) X(mmap_ovl_ext4)
#undef X
	{0, 0}};

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	if (argc < 2) return 2;
	if (!strcmp(argv[1], "noop")) return 42;
	if (!strcmp(argv[1], "list")) { for (struct t *t = tests; t->name; t++) puts(t->name); return 0; }
	if (!strcmp(argv[1], "recv-tcp")) return recv_tcp();
	if (!strcmp(argv[1], "recv-udp")) return recv_udp(argc > 2 ? atoi(argv[2]) : 7002);
	if (!strcmp(argv[1], "lo-up")) return lo_up();
	if (!strcmp(argv[1], "ovl")) {
		// one write through the merged mount: copy-up of a lower file
		T = "ovl";
		stage("op");
		errno = 0;
		int fd = open("/merged/f", O_WRONLY | O_APPEND);
		R = fd < 0 ? -1 : write(fd, "+UPPER", 6);
		E = errno;
		stage("post");
		close(fd);
		strcpy(path, "/merged/f");
		return expect_file("LOWER-CONTENT+UPPER", 19);
	}
	if (!strcmp(argv[1], "target") && argc > 3) { T = "target"; return target(argv[2], !strcmp(argv[3], "open")); }
	if (!strcmp(argv[1], "setup")) { T = "setup"; put(SECRET, SECRETTXT, 0600); return 0; }
	for (struct t *t = tests; t->name; t++)
		if (!strcmp(t->name, argv[1])) {
			T = t->name;
			snprintf(path, sizeof path, WORK "/%s", t->name);
			stage("pre");
			return t->fn();
		}
	fprintf(stderr, "unknown test %s\n", argv[1]);
	return 2;
}
