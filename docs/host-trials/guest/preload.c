/*
 * A harmless loader probe for the AppArmor guests (bn-23ep, review
 * cr-ejh1ks). Loaded with LD_PRELOAD or LD_AUDIT into a dynamically linked
 * program, its constructor records the AppArmor label it runs under, then
 * tries unshare(CLONE_NEWUSER) and, if that works, writes a one-ID uid_map
 * (which needs CAP_SETUID in the new namespace: the restriction denies it
 * to an unconfined program). It writes the result to
 * /tmp/playpen-loader-probe-<uid>.txt and changes nothing else. A static
 * binary has no loader, so the constructor never runs and no file appears.
 *
 * No libc: raw system calls only, so the .so built on the host loads in
 * any x86-64 guest. Build: cc -shared -fPIC -nostdlib -O2 -o preload.so
 * preload.c
 */
typedef unsigned long u64;

static long sys(long n, long a, long b, long c)
{
	long r;
	__asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c)
			 : "rcx", "r11", "memory");
	return r;
}

enum { SYS_read = 0, SYS_write = 1, SYS_open = 2, SYS_close = 3,
       SYS_getuid = 102, SYS_unshare = 272 };
#define O_RDONLY 0
#define O_WRONLY 1
#define O_CREAT 0100
#define O_TRUNC 01000
#define CLONE_NEWUSER 0x10000000

static int put(char *p, const char *s)
{
	int n = 0;
	while (s[n]) {
		p[n] = s[n];
		n++;
	}
	return n;
}

static int num(char *p, long v)
{
	char t[24];
	int n = 0, k = 0;
	if (v < 0) {
		p[k++] = '-';
		v = -v;
	}
	do {
		t[n++] = (char)('0' + v % 10);
		v /= 10;
	} while (v);
	while (n)
		p[k++] = t[--n];
	return k;
}

__attribute__((constructor)) static void probe(void)
{
	char buf[512], path[64];
	int n = 0, k;
	long uid = sys(SYS_getuid, 0, 0, 0);
	long fd, r, w = 1;

	n += put(buf + n, "label=");
	fd = sys(SYS_open, (long)"/proc/self/attr/current", O_RDONLY, 0);
	if (fd >= 0) {
		r = sys(SYS_read, fd, (long)(buf + n), 200);
		if (r > 0) {
			n += (int)r;
			if (buf[n - 1] == '\n')
				n--;
		}
		sys(SYS_close, fd, 0, 0);
	}
	n += put(buf + n, "\nunshare=");
	r = sys(SYS_unshare, CLONE_NEWUSER, 0, 0);
	n += num(buf + n, r);
	if (r == 0) {
		char map[48];
		int m = put(map, "0 ");
		m += num(map + m, uid);
		m += put(map + m, " 1\n");
		fd = sys(SYS_open, (long)"/proc/self/uid_map", O_WRONLY, 0);
		w = fd < 0 ? fd : sys(SYS_write, fd, (long)map, m);
		if (fd >= 0)
			sys(SYS_close, fd, 0, 0);
	}
	n += put(buf + n, "\nuid_map_write=");
	n += num(buf + n, w);
	n += put(buf + n, "\n");

	k = put(path, "/tmp/playpen-loader-probe-");
	k += num(path + k, uid);
	k += put(path + k, ".txt");
	path[k] = 0;
	fd = sys(SYS_open, (long)path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (fd >= 0) {
		sys(SYS_write, fd, (long)buf, n);
		sys(SYS_close, fd, 0, 0);
	}
}

/* LD_AUDIT needs this symbol; returning the version accepts the interface. */
unsigned int la_version(unsigned int version)
{
	return version;
}
