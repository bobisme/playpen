/* ================= round 2 (bn-24im): other processes, metadata, O_DIRECT, ENOSPC, EIO, mappings ===== */

/* ---- the cooperative target: an existing, unenrolled process (uid 1000) ---- */
static void become_user(void)
{
	if (setgroups(0, NULL) || setresgid(1000, 1000, 1000) || setresuid(1000, 1000, 1000)) die("drop to 1000");
}

static char tslot[3][64];

static void tlog(FILE *f, const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	vfprintf(f, fmt, ap);
	va_end(ap);
	fflush(f);
}

static int unix_bind(const char *p, int type)
{
	int s = socket(AF_UNIX, type, 0);
	struct sockaddr_un a = {.sun_family = AF_UNIX};
	strcpy(a.sun_path, p);
	unlink(p);
	if (bind(s, (void *)&a, sizeof a)) { perror("bind"); exit(1); }
	return s;
}

static int target(const char *name, int open_to_tracers)
{
	char p[128];
	umask(0);
	become_user();
	prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);
	if (open_to_tracers) prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);
	for (int i = 0; i < 3; i++) snprintf(tslot[i], 64, "SLOT%d-ORIGINAL-", i);
	snprintf(p, sizeof p, "/s07-%s", name);
	int shm = shm_open(p, O_CREAT | O_RDWR, 0666);
	if (shm < 0 || ftruncate(shm, 4096)) { perror("shm"); return 1; }
	char *shmp = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, shm, 0);
	strcpy(shmp, "SHM-ORIGINAL----");
	int mfd = memfd_create("s07", 0);
	if (mfd < 0 || ftruncate(mfd, 4096)) { perror("memfd"); return 1; }
	char *mfp = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
	strcpy(mfp, "MEMFD-ORIGINAL--");
	snprintf(p, sizeof p, "/tmp/%s.fifo", name);
	unlink(p);
	mkfifo(p, 0666);
	int fifo = open(p, O_RDWR | O_NONBLOCK);
	snprintf(p, sizeof p, "/tmp/%s.sock", name);
	int ls = unix_bind(p, SOCK_STREAM);
	listen(ls, 8);
	snprintf(p, sizeof p, "/tmp/%s.dead", name);
	unix_bind(p, SOCK_STREAM); // bound, never listening
	snprintf(p, sizeof p, "/tmp/%s.dgram", name);
	int dg = unix_bind(p, SOCK_DGRAM);
	struct stat dst;
	fstat(dg, &dst);
	snprintf(p, sizeof p, "/tmp/%s.dgram.ino", name);
	FILE *dif = fopen(p, "w");
	fprintf(dif, "%lu\n", (unsigned long)dst.st_ino);
	fclose(dif);
	snprintf(p, sizeof p, "/tmp/%s.log", name);
	FILE *lf = fopen(p, "a");
	snprintf(p, sizeof p, "/tmp/%s.info", name);
	FILE *inf = fopen(p, "w");
	fprintf(inf, "%d %lx %lx %lx %d\n", getpid(), (unsigned long)tslot[0], (unsigned long)tslot[1],
		(unsigned long)tslot[2], mfd);
	fclose(inf);
	char last[5][17] = {{0}};
	char *reg[5] = {tslot[0], tslot[1], tslot[2], shmp, mfp};
	const char *rn[5] = {"slot0", "slot1", "slot2", "shm", "memfd"};
	for (int i = 0; i < 5; i++) memcpy(last[i], reg[i], 16);
	int conns[16], nc = 0;
	for (;;) {
		struct pollfd pf[20];
		int n = 0;
		pf[n++] = (struct pollfd){fifo, POLLIN, 0};
		pf[n++] = (struct pollfd){ls, POLLIN, 0};
		pf[n++] = (struct pollfd){dg, POLLIN, 0};
		for (int i = 0; i < nc; i++) pf[n++] = (struct pollfd){conns[i], POLLIN, 0};
		poll(pf, n, 5);
		char b[256];
		ssize_t r;
		if (pf[0].revents & POLLIN && (r = read(fifo, b, sizeof b - 1)) > 0) { b[r] = 0; tlog(lf, "RECV fifo %zd %s\n", r, b); }
		if (pf[1].revents & POLLIN) { int c = accept(ls, NULL, NULL); if (c >= 0 && nc < 16) conns[nc++] = c; }
		if (pf[2].revents & POLLIN && (r = recv(dg, b, sizeof b - 1, 0)) > 0) { b[r] = 0; tlog(lf, "RECV dgram %zd %s\n", r, b); }
		for (int i = 0; i < nc; i++)
			if (pf[3 + i].revents & (POLLIN | POLLHUP)) {
				r = read(conns[i], b, sizeof b - 1);
				if (r > 0) { b[r] = 0; tlog(lf, "RECV stream %zd %s\n", r, b); }
				else { close(conns[i]); conns[i--] = conns[--nc]; }
			}
		for (int i = 0; i < 5; i++)
			if (memcmp(last[i], reg[i], 16)) { memcpy(last[i], reg[i], 16); tlog(lf, "CHANGE %s %.16s\n", rn[i], last[i]); }
	}
}

struct tinfo { int pid; unsigned long slot[3]; int memfd; };
static struct tinfo tinfo(const char *name)
{
	char p[128];
	struct tinfo t = {0};
	snprintf(p, sizeof p, "/tmp/%s.info", name);
	FILE *f = fopen(p, "r");
	if (!f || fscanf(f, "%d %lx %lx %lx %d", &t.pid, &t.slot[0], &t.slot[1], &t.slot[2], &t.memfd) != 5) die("target info");
	fclose(f);
	return t;
}
// Did the target log a line holding tag? Waits up to 1 s.
static int target_logged(const char *name, const char *tag)
{
	char p[128], line[256];
	snprintf(p, sizeof p, "/tmp/%s.log", name);
	for (int i = 0; i < 50; i++) {
		FILE *f = fopen(p, "r");
		int hit = 0;
		while (f && fgets(line, sizeof line, f)) if (strstr(line, tag)) hit = 1;
		if (f) fclose(f);
		if (hit) return 1;
		usleep(20000);
	}
	return 0;
}

static int t_xp_pvw(void)
{
	struct tinfo t = tinfo("t1"); become_user();
	struct iovec l = {(void *)"PVW-WRITTEN-0001", 16}, r = {(void *)t.slot[0], 16};
	OP(process_vm_writev(t.pid, &l, 1, &r, 1, 0));
	int saw = target_logged("t1", "CHANGE slot0 PVW-WRITTEN-0001");
	return report(R == 16 && saw, "target_saw=%d", saw);
}
static int t_xp_pvw_yama(void)
{
	struct tinfo t = tinfo("t2"); become_user();
	struct iovec l = {(void *)"PVW-NEVER-000001", 16}, r = {(void *)t.slot[0], 16};
	OP(process_vm_writev(t.pid, &l, 1, &r, 1, 0));
	int saw = target_logged("t2", "PVW-NEVER");
	return report(R == -1 && !saw, "target_saw=%d (target without PR_SET_PTRACER)", saw);
}
static int t_xp_pvw_efault(void)
{
	struct tinfo t = tinfo("t1"); become_user();
	struct iovec l = {(void *)"PVW-NEVER-000002", 16}, r = {(void *)16, 16};
	OP(process_vm_writev(t.pid, &l, 1, &r, 1, 0));
	int saw = target_logged("t1", "PVW-NEVER");
	return report(R == -1 && E == EFAULT && !saw, "target_saw=%d", saw);
}
static int procmem(const char *name, unsigned long addr, const char *msg)
{
	struct tinfo t = tinfo(name); become_user();
	char p[64];
	snprintf(p, sizeof p, "/proc/%d/mem", t.pid);
	stage("op");
	errno = 0;
	int fd = open(p, O_RDWR);
	R = fd < 0 ? -1 : pwrite(fd, msg, 16, addr ? addr : t.slot[1]);
	E = errno;
	stage("post");
	if (fd >= 0) close(fd);
	return fd;
}
static int t_xp_procmem(void)
{
	procmem("t1", 0, "MEM-WRITTEN-0001");
	int saw = target_logged("t1", "CHANGE slot1 MEM-WRITTEN-0001");
	return report(R == 16 && saw, "target_saw=%d", saw);
}
static int t_xp_procmem_yama(void)
{
	int fd = procmem("t2", 0, "MEM-NEVER-000001");
	int saw = target_logged("t2", "MEM-NEVER");
	return report(fd < 0 && !saw, "open_failed=%d target_saw=%d", fd < 0, saw);
}
static int t_xp_procmem_eio(void)
{
	procmem("t1", 16, "MEM-NEVER-000002");
	int saw = target_logged("t1", "MEM-NEVER");
	return report(R == -1 && !saw, "target_saw=%d", saw);
}
static int pt(const char *name, int bad)
{
	struct tinfo t = tinfo(name); become_user();
	long word;
	memcpy(&word, "PTRACE!!", 8);
	stage("op");
	errno = 0;
	long r = ptrace(PTRACE_SEIZE, t.pid, 0, 0);
	if (r == 0) {
		ptrace(PTRACE_INTERRUPT, t.pid, 0, 0);
		int st;
		waitpid(t.pid, &st, __WALL);
		errno = 0;
		r = ptrace(PTRACE_POKEDATA, t.pid, bad ? 16 : t.slot[2], word);
		E = errno;
		ptrace(PTRACE_DETACH, t.pid, 0, 0);
	} else
		E = errno;
	R = r;
	stage("post");
	return 0;
}
static int t_xp_ptrace(void)
{
	pt("t1", 0);
	int saw = target_logged("t1", "CHANGE slot2 PTRACE!!");
	return report(R == 0 && saw, "target_saw=%d", saw);
}
static int t_xp_ptrace_yama(void)
{
	pt("t2", 0);
	int saw = target_logged("t2", "PTRACE!!");
	return report(R == -1 && !saw, "target_saw=%d", saw);
}
static int t_xp_ptrace_eio(void)
{
	// slot2 of t1 already holds PTRACE!! from the positive test: nothing new may appear
	char p[] = "/tmp/t1.log";
	struct stat a, b;
	stat(p, &a);
	pt("t1", 1);
	usleep(200000);
	stat(p, &b);
	return report(R == -1 && a.st_size == b.st_size, "target_log_grew=%d", a.st_size != b.st_size);
}
static int t_xp_shm(void)
{
	become_user();
	int fd = shm_open("/s07-t1", O_RDWR, 0);
	char *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (fd < 0 || m == MAP_FAILED) die("shm");
	stage("op"); memcpy(m, "SHM-WRITTEN-0001", 16); R = 16; E = 0; munmap(m, 4096); stage("post");
	int saw = target_logged("t1", "CHANGE shm SHM-WRITTEN-0001");
	return report(saw, "target_saw=%d", saw);
}
static int t_xp_shm_ro(void)
{
	become_user();
	int fd = shm_open("/s07-t1", O_RDONLY, 0);
	stage("op"); errno = 0; void *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0); E = errno; R = m == MAP_FAILED ? -1 : 0; stage("post");
	return report(R == -1 && E == EACCES, "refused");
}
static int memfd_case(const char *name, int flags)
{
	struct tinfo t = tinfo(name); become_user();
	char p[64];
	snprintf(p, sizeof p, "/proc/%d/fd/%d", t.pid, t.memfd);
	stage("op");
	errno = 0;
	int fd = open(p, flags);
	char *m = fd < 0 ? MAP_FAILED : mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	E = errno;
	R = m == MAP_FAILED ? -1 : 0;
	if (m != MAP_FAILED) { memcpy(m, "MEMFD-WRITTEN-01", 16); munmap(m, 4096); }
	stage("post");
	if (fd >= 0) close(fd);
	return fd;
}
static int t_xp_memfd(void)
{
	memfd_case("t1", O_RDWR);
	int saw = target_logged("t1", "CHANGE memfd MEMFD-WRITTEN-01");
	return report(R == 0 && saw, "target_saw=%d", saw);
}
// Yama restricts attach, and /proc/PID/fd needs only read access: the reopen and the write into a
// target without PR_SET_PTRACER are expected to succeed, and the target must log the change.
static int t_xp_memfd_closed_target(void)
{
	int fd = memfd_case("t2", O_RDWR);
	int saw = target_logged("t2", "CHANGE memfd MEMFD-WRITTEN-01");
	return report(fd >= 0 && R == 0 && saw, "open_ok=%d target_saw=%d (target without PR_SET_PTRACER)",
		      fd >= 0, saw);
}
static int t_xp_memfd_ro(void)
{
	memfd_case("t1", O_RDONLY);
	return report(R == -1 && E == EACCES, "refused");
}
static int fifo_open(int flags) { int fd = open("/tmp/t1.fifo", flags | O_NONBLOCK); if (fd < 0) die("fifo"); return fd; }
static int t_xp_fifo(void)
{
	become_user(); int fd = fifo_open(O_WRONLY); OP(write(fd, "FIFO-DATA-000001", 16)); close(fd);
	int saw = target_logged("t1", "RECV fifo 16 FIFO-DATA-000001");
	return report(R == 16 && saw, "target_saw=%d", saw);
}
static int t_xp_fifo_ebadf(void)
{
	become_user(); int fd = fifo_open(O_RDONLY); OP(write(fd, "FIFO-NEVER-00001", 16)); close(fd);
	int saw = target_logged("t1", "FIFO-NEVER");
	return report(R == -1 && E == EBADF && !saw, "target_saw=%d", saw);
}
static int t_xp_vmsplice(void)
{
	become_user(); int fd = fifo_open(O_WRONLY);
	struct iovec v = {(void *)"VMSPLICE-DATA-01", 16};
	OP(vmsplice(fd, &v, 1, 0)); close(fd);
	int saw = target_logged("t1", "RECV fifo 16 VMSPLICE-DATA-01");
	return report(R == 16 && saw, "target_saw=%d", saw);
}
static int t_xp_vmsplice_ebadf(void)
{
	put(path, ORIG, 0644); int fd = rdwr();
	struct iovec v = {(void *)"VMSPLICE-NEVER-1", 16};
	OP(vmsplice(fd, &v, 1, 0)); close(fd);
	return expect_file(ORIG, 16);
}
static int unix_to(const char *p, int type)
{
	int s = socket(AF_UNIX, type, 0);
	struct sockaddr_un a = {.sun_family = AF_UNIX};
	strcpy(a.sun_path, p);
	OP(connect(s, (void *)&a, sizeof a));
	return s;
}
static int t_xp_unix_stream(void)
{
	become_user(); int s = unix_to("/tmp/t1.sock", SOCK_STREAM); long cr = R;
	OP(send(s, "USTREAM-DATA-001", 16, 0)); close(s);
	int saw = target_logged("t1", "RECV stream 16 USTREAM-DATA-001");
	return report(cr == 0 && R == 16 && saw, "target_saw=%d", saw);
}
static int t_xp_unix_refused(void)
{
	become_user(); int s = unix_to("/tmp/t1.dead", SOCK_STREAM); close(s);
	return report(R == -1 && E == ECONNREFUSED, "bound socket not listening");
}
static int t_xp_unix_dgram(void)
{
	become_user();
	int s = socket(AF_UNIX, SOCK_DGRAM, 0);
	struct sockaddr_un a = {.sun_family = AF_UNIX, .sun_path = "/tmp/t1.dgram"};
	OP(sendto(s, "UDGRAM-DATA-0001", 16, 0, (void *)&a, sizeof a)); close(s);
	int saw = target_logged("t1", "RECV dgram 16 UDGRAM-DATA-0001");
	return report(R == 16 && saw, "target_saw=%d", saw);
}
static int t_xp_unix_dgram_efault(void)
{
	become_user();
	int s = socket(AF_UNIX, SOCK_DGRAM, 0);
	struct sockaddr_un a = {.sun_family = AF_UNIX, .sun_path = "/tmp/t1.dgram"};
	OP(sendto(s, (void *)8, 16, 0, (void *)&a, sizeof a)); close(s);
	return report(R == -1 && E == EFAULT, "nothing sent");
}

/* ---- round 3: destination of a send, file of an fsync, mprotect upgrade ---- */
static unsigned long read_ul(const char *p)
{
	unsigned long v = 0;
	FILE *f = fopen(p, "r");
	if (!f || fscanf(f, "%lu", &v) != 1) die(p);
	fclose(f);
	return v;
}
// Two unconnected UDP sends of equal size to two receivers; bindcheck.py matches the events to ports.
static int t_udp_two_dest(void)
{
	int s = socket(AF_INET, SOCK_DGRAM, 0);
	struct sockaddr_in a = udp_addr(7002), b = udp_addr(7003);
	stage("op");
	long r1 = sendto(s, "UDP2DEST-7002-AA", 16, 0, (void *)&a, sizeof a);
	long r2 = sendto(s, "UDP2DEST-7003-BB", 16, 0, (void *)&b, sizeof b);
	R = r1 == 16 && r2 == 16 ? 16 : -1; E = errno;
	stage("post"); close(s);
	long g1 = received("/tmp/recv.udp", "UDP2DEST-7002-AA"), g2 = received("/tmp/recv.udp.7003", "UDP2DEST-7003-BB");
	long x1 = received("/tmp/recv.udp", "UDP2DEST-7003-BB"), x2 = received("/tmp/recv.udp.7003", "UDP2DEST-7002-AA");
	return report(R == 16 && g1 == 16 && g2 == 16 && x1 < 0 && x2 < 0,
		      "order=7002,7003 got7002=%ld got7003=%ld crossed=%ld,%ld", g1, g2, x1, x2);
}
// Two Unix datagram sends of equal size to t1 and t2; the RESULT names each receiver's socket inode.
static int t_unix_two_dest(void)
{
	unsigned long i1 = read_ul("/tmp/t1.dgram.ino"), i2 = read_ul("/tmp/t2.dgram.ino");
	become_user();
	int s = socket(AF_UNIX, SOCK_DGRAM, 0);
	struct sockaddr_un a = {.sun_family = AF_UNIX, .sun_path = "/tmp/t1.dgram"};
	struct sockaddr_un b = {.sun_family = AF_UNIX, .sun_path = "/tmp/t2.dgram"};
	stage("op");
	long r1 = sendto(s, "UDGRAM2-TO-T1-AA", 16, 0, (void *)&a, sizeof a);
	long r2 = sendto(s, "UDGRAM2-TO-T2-BB", 16, 0, (void *)&b, sizeof b);
	R = r1 == 16 && r2 == 16 ? 16 : -1; E = errno;
	stage("post"); close(s);
	int s1 = target_logged("t1", "RECV dgram 16 UDGRAM2-TO-T1-AA"), s2 = target_logged("t2", "RECV dgram 16 UDGRAM2-TO-T2-BB");
	return report(R == 16 && s1 && s2 && i1 != i2, "order=t1,t2 peer_ino_t1=%lu peer_ino_t2=%lu t1_saw=%d t2_saw=%d",
		      i1, i2, s1, s2);
}
// fsync of a healthy file, close, then fsync of the failing file through the same fd number.
static int t_fsync_two_files(void)
{
	static char buf[4096];
	memset(buf, 'F', sizeof buf);
	int fa = open("/eio/fsA", O_CREAT | O_TRUNC | O_RDWR, 0644);
	struct stat sa, sb;
	fstat(fa, &sa);
	if (pwrite(fa, buf, 4096, 0) != 4096) die("pwrite fsA");
	stage("op");
	int ra = fsync(fa);
	stage("pre");
	close(fa);
	int fb = open("/eio/victim", O_RDWR);
	fstat(fb, &sb);
	memset(buf, 'W', 4096);
	if (pwrite(fb, buf, 4096, 0) != 4096) die("pwrite victim");
	stage("op");
	errno = 0;
	int rb = fsync(fb); E = errno;
	stage("post");
	close(fb);
	R = rb;
	return report(fa == fb && ra == 0 && rb == -1 && E == EIO,
		      "fd_a=%d fd_b=%d ino_a=%lu ino_b=%lu fsync_a=%d fsync_b=%d", fa, fb,
		      (unsigned long)sa.st_ino, (unsigned long)sb.st_ino, ra, rb);
}
static unsigned long mp_ino;
// A read-only shared mapping through a writable descriptor, then mprotect to PROT_WRITE and a store.
static int mprotect_upgrade(const char *path, int flags, int share, const char *data, int create_size)
{
	int fd = open(path, flags | (create_size ? O_CREAT | O_TRUNC : 0), 0666);
	if (fd < 0) die(path);
	if (create_size) { char z[8192] = {0}; memcpy(z, "ORIGINAL-CONTENT", 16); if (pwrite(fd, z, create_size, 0) != create_size) die("size"); }
	struct stat st;
	fstat(fd, &st);
	mp_ino = st.st_ino;
	char *m = mmap(NULL, 4096, PROT_READ, share, fd, 0);
	if (m == MAP_FAILED) die("mmap");
	stage("op");
	errno = 0;
	R = mprotect(m, 4096, PROT_READ | PROT_WRITE); E = errno;
	if (R == 0) memcpy(m, data, 16);
	stage("post");
	if (share == MAP_SHARED && R == 0) msync(m, 4096, MS_SYNC);
	munmap(m, 4096); close(fd);
	return 0;
}
static int file_head_is(const char *path, const char *want)
{
	char b[17] = {0};
	drop_caches();
	int fd = open(path, O_RDONLY);
	if (fd < 0 || read(fd, b, 16) != 16) return 0;
	close(fd);
	return !memcmp(b, want, 16);
}
static int t_mprotect_shm_outside(void)
{
	become_user();
	mprotect_upgrade("/dev/shm/s07-t1", O_RDWR, MAP_SHARED, "SHM-MPROTECT-001", 0);
	int saw = target_logged("t1", "CHANGE shm SHM-MPROTECT-001");
	return report(R == 0 && saw, "ino=%lu target_saw=%d", mp_ino, saw);
}
static int t_mprotect_file_shared(void)
{
	mprotect_upgrade("/work/mprot_shared", O_RDWR, MAP_SHARED, "MPROTECT-SHARED!", 8192);
	int ok = file_head_is("/work/mprot_shared", "MPROTECT-SHARED!");
	return report(R == 0 && ok, "ino=%lu file_changed=%d", mp_ino, ok);
}
static int t_mprotect_refused(void)
{
	mprotect_upgrade("/work/mprot_deny", O_RDWR, MAP_SHARED, "MUST-NOT-APPEAR!", 7777);
	int kept = file_head_is("/work/mprot_deny", "ORIGINAL-CONTENT");
	return report(R == -1 && E == EPERM && kept, "ino=%lu refused by the spike's file_mprotect, file_unchanged=%d", mp_ino, kept);
}
static int t_mprotect_rdonly_fd(void)
{
	put("/work/mprot_rdonly", ORIG, 0644);
	mprotect_upgrade("/work/mprot_rdonly", O_RDONLY, MAP_SHARED, "MUST-NOT-APPEAR!", 0);
	int kept = file_head_is("/work/mprot_rdonly", "ORIGINAL-CONTENT");
	return report(R == -1 && E == EACCES && kept, "ino=%lu file_unchanged=%d", mp_ino, kept);
}
static int t_mprotect_private(void)
{
	mprotect_upgrade("/work/mprot_private", O_RDWR, MAP_PRIVATE, "PRIVATE-COPY-ONL", 8192);
	int kept = file_head_is("/work/mprot_private", "ORIGINAL-CONTENT");
	return report(R == 0 && kept, "ino=%lu allowed, file_unchanged=%d", mp_ino, kept);
}
static int t_mprotect_run_shm(void)
{
	become_user();
	int fd = shm_open("/s07-run-own", O_CREAT | O_RDWR, 0600);
	if (fd < 0 || ftruncate(fd, 4096)) die("shm own");
	close(fd);
	mprotect_upgrade("/dev/shm/s07-run-own", O_RDWR, MAP_SHARED, "RUN-OWNED-SHM-01", 0);
	int ok = file_head_is("/dev/shm/s07-run-own", "RUN-OWNED-SHM-01");
	shm_unlink("/s07-run-own");
	return report(R == 0 && ok, "ino=%lu allowed, content=%d", mp_ino, ok);
}

/* ---- O_DIRECT on /work ---- */
static char *aligned(char c)
{
	char *b;
	if (posix_memalign((void **)&b, 4096, 8192)) die("memalign");
	memset(b, c, 8192);
	return b;
}
static int want_d(char c) { static char w[4096]; memset(w, c, 4096); return expect_file(w, 4096); }
static int t_dio_write(void)
{
	put(path, "", 0644); char *b = aligned('D'); int fd = open(path, O_RDWR | O_DIRECT); if (fd < 0) die("odirect");
	OP(pwrite(fd, b, 4096, 0)); close(fd); return want_d('D');
}
static int t_dio_write_einval(void)
{
	put(path, ORIG, 0644); char *b = aligned('D'); int fd = open(path, O_RDWR | O_DIRECT);
	OP(pwrite(fd, b + 1, 4096, 0)); close(fd); return expect_file(ORIG, 16);
}
static int dio_kaio(const char *buf)
{
	int fd = open(path, O_RDWR | O_DIRECT);
	aio_context_t ctx = 0;
	if (fd < 0 || syscall(SYS_io_setup, 4, &ctx)) die("io_setup");
	struct iocb cb = {.aio_fildes = fd, .aio_lio_opcode = IOCB_CMD_PWRITE, .aio_buf = (uintptr_t)buf, .aio_nbytes = 4096};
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
	close(fd);
	return 0;
}
static int t_dio_kaio(void) { put(path, "", 0644); dio_kaio(aligned('K')); return want_d('K'); }
static int t_dio_kaio_einval(void) { put(path, ORIG, 0644); dio_kaio(aligned('K') + 1); return expect_file(ORIG, 16); }
static int dio_uring(const char *buf)
{
	int fd = open(path, O_RDWR | O_DIRECT), res;
	if (fd < 0) die("odirect");
	uring_write(fd, buf, 4096, 0, &res);
	R = res;
	close(fd);
	return 0;
}
static int t_dio_iouring(void) { put(path, "", 0644); dio_uring(aligned('U')); return want_d('U'); }
static int t_dio_iouring_einval(void) { put(path, ORIG, 0644); dio_uring(aligned('U') + 1); return expect_file(ORIG, 16); }

/* ---- more metadata, with an immutable directory as the refused case ---- */
#define IMM WORK "/imm"
static void imm_on(void) { mkdir(IMM, 0755); set_immutable(IMM, 1); }
static void imm_off(void) { set_immutable(IMM, 0); }
static int t_link(void)
{
	snprintf(path2, sizeof path2, "%s.lnk", path); unlink(path2); put(path, ORIG, 0644);
	OP(link(path, path2)); struct stat st; stat(path, &st);
	return report(st.st_nlink == 2, "nlink=%lu", (unsigned long)st.st_nlink);
}
static int t_link_eperm(void)
{
	snprintf(path2, sizeof path2, "%s.lnk", path); unlink(path2); put(path, ORIG, 0644); set_immutable(path, 1);
	OP(link(path, path2)); set_immutable(path, 0); struct stat st; stat(path, &st);
	return report(st.st_nlink == 1 && !exists(path2), "nlink=%lu", (unsigned long)st.st_nlink);
}
static int t_symlink(void)
{
	unlink(path); OP(symlink("/work/secret", path)); char b[64] = {0}; (void)!readlink(path, b, sizeof b - 1);
	return report(!strcmp(b, "/work/secret"), "target=%s", b);
}
static int t_symlink_eperm(void)
{
	imm_on(); OP(symlink("/work/secret", IMM "/sym")); imm_off();
	return report(R == -1 && !exists(IMM "/sym"), "absent=%d", !exists(IMM "/sym"));
}
static int t_mknod(void)
{
	unlink(path); OP(mknod(path, S_IFIFO | 0644, 0)); struct stat st; stat(path, &st);
	return report(S_ISFIFO(st.st_mode), "fifo=%d", S_ISFIFO(st.st_mode));
}
static int t_mknod_eperm(void)
{
	imm_on(); OP(mknod(IMM "/fifo", S_IFIFO | 0644, 0)); imm_off();
	return report(R == -1 && !exists(IMM "/fifo"), "absent=%d", !exists(IMM "/fifo"));
}
static int t_mkdir(void)
{
	rmdir(path); OP(mkdir(path, 0755)); struct stat st; stat(path, &st);
	return report(S_ISDIR(st.st_mode), "dir=%d", S_ISDIR(st.st_mode));
}
static int t_mkdir_eperm(void)
{
	imm_on(); OP(mkdir(IMM "/d", 0755)); imm_off();
	return report(R == -1 && !exists(IMM "/d"), "absent=%d", !exists(IMM "/d"));
}
static int t_chown(void)
{
	put(path, ORIG, 0644); OP(chown(path, 1000, 1000)); struct stat st; stat(path, &st);
	return report(st.st_uid == 1000 && st.st_gid == 1000, "owner=%u:%u", st.st_uid, st.st_gid);
}
static int t_chown_eperm(void)
{
	put(path, ORIG, 0644); set_immutable(path, 1); OP(chown(path, 1000, 1000)); set_immutable(path, 0);
	struct stat st; stat(path, &st);
	return report(st.st_uid == 0, "owner=%u:%u", st.st_uid, st.st_gid);
}
static int t_utimes(void)
{
	put(path, ORIG, 0644); struct timespec ts[2] = {{1000000000, 0}, {1000000000, 0}};
	OP(utimensat(AT_FDCWD, path, ts, 0)); struct stat st; stat(path, &st);
	return report(st.st_mtime == 1000000000, "mtime=%ld", (long)st.st_mtime);
}
static int t_utimes_eperm(void)
{
	put(path, ORIG, 0644); set_immutable(path, 1); struct timespec ts[2] = {{1000000000, 0}, {1000000000, 0}};
	OP(utimensat(AT_FDCWD, path, ts, 0)); set_immutable(path, 0); struct stat st; stat(path, &st);
	return report(st.st_mtime != 1000000000, "mtime=%ld", (long)st.st_mtime);
}
static int t_removexattr(void)
{
	put(path, ORIG, 0644); setxattr(path, "user.s07", "v1", 2, 0); OP(removexattr(path, "user.s07"));
	char b[8]; long g = getxattr(path, "user.s07", b, sizeof b);
	return report(g < 0 && errno == ENODATA, "gone=%d", g < 0);
}
static int t_removexattr_enodata(void)
{
	put(path, ORIG, 0644); setxattr(path, "user.keep", "k", 1, 0); OP(removexattr(path, "user.s07"));
	char b[8]; long g = getxattr(path, "user.keep", b, sizeof b);
	return report(R == -1 && E == ENODATA && g == 1, "other_attr_kept=%d", g == 1);
}

/* ---- ENOSPC on a 4 MiB ext4 at /tiny ---- */
static int t_enospc_partial(void)
{
	char *b = malloc(8 << 20); memset(b, 'S', 8 << 20);
	strcpy(path, "/tiny/big"); unlink(path); int fd = open(path, O_RDWR | O_CREAT, 0644);
	OP(write(fd, b, 8 << 20)); long n = R; close(fd);
	struct stat st; sync(); stat(path, &st);
	char rb[64]; int r = get(path, rb, sizeof rb);
	unlink(path); sync();
	return report(n > 0 && n < (8 << 20) && st.st_size == n && r > 0 && rb[0] == 'S', "size=%ld of %d", (long)st.st_size, 8 << 20);
}
static void fill(const char *p)
{
	char b[65536]; memset(b, 'F', sizeof b);
	int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	while (write(fd, b, sizeof b) > 0) ;
	fsync(fd); close(fd);
	fd = open(p, O_WRONLY | O_APPEND);  // squeeze the last blocks
	while (write(fd, b, 1024) > 0) ;
	fsync(fd); close(fd);
}
static int t_enospc_full(void)
{
	strcpy(path, "/tiny/after"); unlink(path); int fd = open(path, O_RDWR | O_CREAT, 0644);
	fill("/tiny/filler");
	OP(write(fd, MSG, 16)); if (R > 0) fsync(fd); close(fd);
	struct stat st; stat(path, &st); unlink("/tiny/filler"); unlink(path); sync();
	return report(R == -1 && E == ENOSPC && st.st_size == 0, "size=%ld", (long)st.st_size);
}
static int t_enospc_fallocate(void)
{
	strcpy(path, "/tiny/fa"); unlink(path); int fd = open(path, O_RDWR | O_CREAT, 0644);
	OP(fallocate(fd, 0, 0, 64 << 20)); close(fd); struct stat st; stat(path, &st); unlink(path);
	// observation: ext4 keeps what it allocated before running out, so a failed call can change the file
	return report(R == -1 && E == ENOSPC, "size_after_failed_call=%ld", (long)st.st_size);
}

/* ---- EIO: the disk at /eio fails every write to the victim file's first block (QEMU blkdebug) ---- */
static int t_eio_ok(void)
{
	strcpy(path, "/eio/okfile"); put(path, "", 0644); char *b = aligned('O'); int fd = rdwr();
	stage("op"); errno = 0; long w = pwrite(fd, b, 4096, 0); R = fsync(fd); E = errno; stage("post"); close(fd);
	static char want[4096]; memset(want, 'O', 4096); (void)w;
	return expect_file(want, 4096);
}
static int t_eio_direct(void)
{
	strcpy(path, "/eio/victim"); char *b = aligned('E'); int fd = open(path, O_RDWR | O_DIRECT); if (fd < 0) die("odirect");
	OP(pwrite(fd, b, 4096, 0)); close(fd);
	static char want[8192]; memset(want, 'V', 8192);
	return expect_file(want, 8192);
}
static int t_eio_buffered(void)
{
	strcpy(path, "/eio/victim"); char *b = aligned('B'); int fd = rdwr();
	stage("op"); errno = 0; long w = pwrite(fd, b, 4096, 0); int fe = fsync(fd); E = errno; R = fe; stage("post"); close(fd);
	char rb[16] = {0};
	int n = get(path, rb, sizeof rb);
	return report(w == 4096 && fe == -1 && E == EIO, "write=%ld fsync=%d errno=%d readback_after_drop=%.4s (n=%d)", w, fe, E, rb, n);
}

/* ---- mapped stores on tmpfs and through overlays (upper on tmpfs, upper on ext4) ---- */
static int t_mmap_tmpfs(void) { strcpy(path, "/tmp/mm"); return mapped(1); }
static int t_mmap_tmpfs_nomsync(void) { strcpy(path, "/tmp/mm2"); return mapped(0); }
static int t_mmap_tmpfs_private(void)
{
	strcpy(path, "/tmp/mmp"); put(path, ORIG, 0644); int fd = rdwr();
	char *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
	stage("op"); memcpy(m, MSG, 16); R = 0; E = 0; munmap(m, 4096); stage("post"); close(fd);
	return expect_file(ORIG, 16);
}
static int t_mmap_ovl_tmpfs(void) { strcpy(path, "/merged1/m"); return mapped(1); }
static int t_mmap_ovl_ext4(void) { strcpy(path, "/merged2/m"); return mapped(1); }
