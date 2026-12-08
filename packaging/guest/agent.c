/* The guest agent of the hostile preview (bn-7d20):
 * /usr/libexec/playpen/agent in the read-only root image, built static by
 * packaging/guest/build-guest.sh and run by init.c as guest root.
 *
 * In order, it:
 *   1. connects to the host's control port (vsock CID 2, port 5000) and
 *      sends READY;
 *   2. reads the run's request from the read-only request drive
 *      (/dev/vdb): the command's arguments, environment and directory, an
 *      optional read-only ext4 input drive to mount at /run/input, and the
 *      artifacts to export;
 *   3. runs the command with standard input from /dev/null, and sends its
 *      standard output and error as frames as they come, with a heartbeat
 *      every HEARTBEAT_S seconds of silence;
 *   4. sends how the command ended;
 *   5. exports each declared artifact on a connection of its own to port
 *      5001: a header line with its index, size and SHA-256, then exactly
 *      that many bytes, and waits for the host's "ok";
 *   6. sends DONE, waits for the host's "ok", and exits. init then
 *      reboots, which ends Firecracker.
 *
 * The formats are those of src/guest_channel.rs, which documents them.
 * Everything this program sends is a guest claim: the host measures sizes
 * and SHA-256s itself and keeps them apart from what is claimed here.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/vm_sockets.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CONTROL_PORT 5000
#define EXPORT_PORT 5001
#define REQUEST_DRIVE "/dev/vdb"
#define INPUT_DIR "/run/input"
#define REQUEST_MAX (1u << 20)
#define ARGS_MAX 4096
#define ENV_MAX 1024
#define EXPORTS_MAX 16
#define FRAME_MAX 65536
#define TEXT_MAX 512
#define HEARTBEAT_S 5
/* After the command exits, how long its output may still arrive from
 * processes it left behind. */
#define LINGER_MS 2000

extern char **environ;

static int ctl = -1;
static struct timespec last_send;

__attribute__((format(printf, 1, 2))) static void say(const char *fmt, ...) {
	char line[TEXT_MAX];
	va_list ap;
	va_start(ap, fmt);
	int n = vsnprintf(line, sizeof line, fmt, ap);
	va_end(ap);
	if (n < 0)
		return;
	if ((size_t)n >= sizeof line)
		n = sizeof line - 1;
	dprintf(1, "playpen-agent: %.*s\n", n, line);
}

static int64_t now_ms(void) {
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static int send_all(int fd, const void *p, size_t n) {
	const unsigned char *b = p;
	while (n > 0) {
		ssize_t w = send(fd, b, n, MSG_NOSIGNAL);
		if (w < 0 && errno == EINTR)
			continue;
		if (w <= 0)
			return -1;
		b += w;
		n -= (size_t)w;
	}
	return 0;
}

/* One frame: a type byte, the payload's length as 4 bytes big-endian, the
 * payload. */
static int frame(char type, const void *p, size_t n) {
	if (ctl < 0 || n > FRAME_MAX)
		return -1;
	unsigned char h[5] = { (unsigned char)type, (unsigned char)(n >> 24), (unsigned char)(n >> 16),
			       (unsigned char)(n >> 8), (unsigned char)n };
	if (send_all(ctl, h, sizeof h) || (n && send_all(ctl, p, n))) {
		say("the control channel failed: %s", strerror(errno));
		close(ctl);
		ctl = -1;
		return -1;
	}
	clock_gettime(CLOCK_MONOTONIC, &last_send);
	return 0;
}

__attribute__((format(printf, 2, 3))) static void text(char type, const char *fmt, ...) {
	char line[TEXT_MAX];
	va_list ap;
	va_start(ap, fmt);
	int n = vsnprintf(line, sizeof line, fmt, ap);
	va_end(ap);
	if (n < 0)
		return;
	if ((size_t)n >= sizeof line)
		n = sizeof line - 1;
	frame(type, line, (size_t)n);
}

static int vsock_connect(unsigned port) {
	for (int i = 0; i < 250; i++) {
		int s = socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);
		if (s < 0)
			return -1;
		struct sockaddr_vm a = { .svm_family = AF_VSOCK, .svm_cid = VMADDR_CID_HOST, .svm_port = port };
		if (connect(s, (struct sockaddr *)&a, sizeof a) == 0)
			return s;
		close(s);
		usleep(20000);
	}
	return -1;
}

/* Waits up to `secs` for the host's "ok\n" on `fd`. */
/* Waits on the control connection for the line `yes` (0) or `no` (-1),
 * skipping up to 64 other lines (answers to exports given up on). Any
 * other end, or `secs` without a byte, is -1. */
static int wait_line(int fd, int secs, const char *yes, const char *no) {
	struct timeval tv = { .tv_sec = secs };
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
	for (int lines = 0; lines < 64; lines++) {
		char line[64];
		size_t n = 0;
		for (;;) {
			char c;
			ssize_t r = recv(fd, &c, 1, 0);
			if (r < 0 && errno == EINTR)
				continue;
			if (r <= 0)
				return -1;
			if (c == '\n')
				break;
			if (n < sizeof line - 1)
				line[n++] = c;
		}
		line[n] = 0;
		if (strcmp(line, yes) == 0)
			return 0;
		if (no && strcmp(line, no) == 0)
			return -1;
	}
	return -1;
}

/* SHA-256 (FIPS 180-4). */
struct sha256 {
	uint32_t h[8];
	uint64_t len;
	unsigned char buf[64];
	size_t n;
};

static const uint32_t K256[64] = {
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256_block(struct sha256 *s, const unsigned char *p) {
	uint32_t w[64];
	for (int i = 0; i < 16; i++)
		w[i] = (uint32_t)p[4 * i] << 24 | (uint32_t)p[4 * i + 1] << 16 | (uint32_t)p[4 * i + 2] << 8 |
		       p[4 * i + 3];
	for (int i = 16; i < 64; i++) {
		uint32_t s0 = ROR(w[i - 15], 7) ^ ROR(w[i - 15], 18) ^ (w[i - 15] >> 3);
		uint32_t s1 = ROR(w[i - 2], 17) ^ ROR(w[i - 2], 19) ^ (w[i - 2] >> 10);
		w[i] = w[i - 16] + s0 + w[i - 7] + s1;
	}
	uint32_t a = s->h[0], b = s->h[1], c = s->h[2], d = s->h[3], e = s->h[4], f = s->h[5], g = s->h[6],
		 h = s->h[7];
	for (int i = 0; i < 64; i++) {
		uint32_t t1 = h + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i];
		uint32_t t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
		h = g;
		g = f;
		f = e;
		e = d + t1;
		d = c;
		c = b;
		b = a;
		a = t1 + t2;
	}
	s->h[0] += a;
	s->h[1] += b;
	s->h[2] += c;
	s->h[3] += d;
	s->h[4] += e;
	s->h[5] += f;
	s->h[6] += g;
	s->h[7] += h;
}

static void sha256_init(struct sha256 *s) {
	static const uint32_t iv[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
					0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };
	memcpy(s->h, iv, sizeof iv);
	s->len = 0;
	s->n = 0;
}

static void sha256_update(struct sha256 *s, const unsigned char *p, size_t n) {
	s->len += n;
	while (n > 0) {
		if (s->n == 0 && n >= 64) {
			sha256_block(s, p);
			p += 64;
			n -= 64;
			continue;
		}
		size_t take = 64 - s->n < n ? 64 - s->n : n;
		memcpy(s->buf + s->n, p, take);
		s->n += take;
		p += take;
		n -= take;
		if (s->n == 64) {
			sha256_block(s, s->buf);
			s->n = 0;
		}
	}
}

static void sha256_hex(struct sha256 *s, char out[65]) {
	uint64_t bits = s->len * 8;
	unsigned char pad = 0x80, zero = 0, lenb[8];
	sha256_update(s, &pad, 1);
	while (s->n != 56)
		sha256_update(s, &zero, 1);
	for (int i = 0; i < 8; i++)
		lenb[i] = (unsigned char)(bits >> (56 - 8 * i));
	sha256_update(s, lenb, 8);
	for (int i = 0; i < 8; i++)
		sprintf(out + 8 * i, "%08" PRIx32, s->h[i]);
	out[64] = 0;
}

/* The request. */
static unsigned char req[REQUEST_MAX + 1];
static size_t req_len, req_pos;
static char *argv_[ARGS_MAX + 1];
static size_t argc_;
static char *envp_[ENV_MAX + 4];
static size_t envc_;
static char *cwd_ = "/tmp";
static char *input_;
static char *exports_[EXPORTS_MAX];
static size_t exportc_;

/* The next record: "KEY LEN\n", LEN bytes, "\n"; or "end\n". The value is
 * NUL-terminated in place (its "\n" becomes the NUL) and must hold no NUL. */
static int record(char **key, char **value) {
	unsigned char *line = req + req_pos;
	unsigned char *nl = memchr(line, '\n', req_len - req_pos);
	if (!nl || nl - line > 64)
		return -1;
	*nl = 0;
	req_pos = (size_t)(nl - req) + 1;
	*key = (char *)line;
	if (!strcmp(*key, "end")) {
		*value = NULL;
		return 0;
	}
	char *sp = strchr(*key, ' ');
	if (!sp || sp[1] < '0' || sp[1] > '9')
		return -1;
	*sp = 0;
	char *end;
	errno = 0;
	unsigned long long n = strtoull(sp + 1, &end, 10);
	if (errno || *end || n > req_len - req_pos || req_len - req_pos - n < 1)
		return -1;
	*value = (char *)req + req_pos;
	if (memchr(*value, 0, n) || req[req_pos + n] != '\n')
		return -1;
	req[req_pos + n] = 0;
	req_pos += n + 1;
	return 0;
}

static const char *read_request(void) {
	static const char magic[] = "playpen-request 1\n";
	int fd = open(REQUEST_DRIVE, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return "cannot open " REQUEST_DRIVE;
	while (req_len < REQUEST_MAX) {
		ssize_t r = read(fd, req + req_len, REQUEST_MAX - req_len);
		if (r < 0 && errno == EINTR)
			continue;
		if (r < 0) {
			close(fd);
			return "cannot read " REQUEST_DRIVE;
		}
		if (r == 0)
			break;
		req_len += (size_t)r;
	}
	close(fd);
	if (req_len < sizeof magic - 1 || memcmp(req, magic, sizeof magic - 1))
		return "the request drive does not start with 'playpen-request 1'";
	req_pos = sizeof magic - 1;
	envp_[envc_++] = "PATH=/usr/sbin:/usr/bin:/sbin:/bin";
	envp_[envc_++] = "HOME=/tmp";
	envp_[envc_++] = "LANG=C.UTF-8";
	for (;;) {
		char *key, *value;
		if (record(&key, &value))
			return "a malformed record in the request";
		if (!value)
			break;
		if (!strcmp(key, "arg")) {
			if (argc_ >= ARGS_MAX)
				return "too many arguments";
			argv_[argc_++] = value;
		} else if (!strcmp(key, "env")) {
			if (envc_ >= ENV_MAX + 3 || !strchr(value, '='))
				return "too many or malformed environment entries";
			envp_[envc_++] = value;
		} else if (!strcmp(key, "cwd")) {
			cwd_ = value;
		} else if (!strcmp(key, "input")) {
			input_ = value;
		} else if (!strcmp(key, "export")) {
			if (exportc_ >= EXPORTS_MAX || value[0] != '/')
				return "too many or relative exports";
			exports_[exportc_++] = value;
		} else {
			return "an unknown record in the request";
		}
	}
	if (argc_ == 0)
		return "the request names no command";
	argv_[argc_] = NULL;
	envp_[envc_] = NULL;
	return NULL;
}

static void heartbeat(void) {
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	if (t.tv_sec - last_send.tv_sec >= HEARTBEAT_S)
		frame('H', NULL, 0);
}

static unsigned char chunk[1u << 20];

/* Runs the command; returns its wait status, or -1. */
static int run(void) {
	int out[2], err[2];
	if (pipe2(out, O_CLOEXEC) || pipe2(err, O_CLOEXEC)) {
		text('A', "pipe: %s", strerror(errno));
		return -1;
	}
	pid_t child = fork();
	if (child < 0) {
		text('A', "fork: %s", strerror(errno));
		return -1;
	}
	if (child == 0) {
		int nul = open("/dev/null", O_RDONLY);
		if (nul < 0 || dup2(nul, 0) < 0 || dup2(out[1], 1) < 0 || dup2(err[1], 2) < 0)
			_exit(126);
		/* An ignored signal stays ignored across exec; the command gets
		 * the default. */
		signal(SIGPIPE, SIG_DFL);
		setsid();
		if (chdir(cwd_)) {
			dprintf(2, "playpen-agent: cannot enter %s: %s\n", cwd_, strerror(errno));
			_exit(126);
		}
		environ = envp_;
		execvp(argv_[0], argv_);
		dprintf(2, "playpen-agent: cannot run %s: %s\n", argv_[0], strerror(errno));
		_exit(127);
	}
	close(out[1]);
	close(err[1]);
	struct pollfd f[2] = { { .fd = out[0], .events = POLLIN }, { .fd = err[0], .events = POLLIN } };
	const char types[2] = { 'O', 'E' };
	int status = 0, exited = 0, open_ = 2;
	int64_t exited_at = 0;
	while (open_ > 0) {
		if (!exited) {
			pid_t p = waitpid(child, &status, WNOHANG);
			if (p == child) {
				exited = 1;
				exited_at = now_ms();
			}
		}
		if (exited && now_ms() - exited_at > LINGER_MS)
			break;
		int r = poll(f, 2, exited ? 100 : 1000);
		if (r < 0 && errno != EINTR)
			break;
		for (int i = 0; i < 2; i++) {
			if (f[i].fd < 0 || !(f[i].revents & (POLLIN | POLLHUP | POLLERR)))
				continue;
			ssize_t n = read(f[i].fd, chunk, FRAME_MAX);
			if (n < 0 && errno == EINTR)
				continue;
			if (n <= 0) {
				close(f[i].fd);
				f[i].fd = -1;
				open_--;
				continue;
			}
			frame(types[i], chunk, (size_t)n);
		}
		heartbeat();
	}
	for (int i = 0; i < 2; i++)
		if (f[i].fd >= 0)
			close(f[i].fd);
	/* What the command left behind in its session ends with it. */
	kill(-child, SIGKILL);
	while (!exited) {
		pid_t p = waitpid(child, &status, 0);
		if (p == child)
			exited = 1;
		else if (p < 0 && errno != EINTR)
			return -1;
		heartbeat();
	}
	return status;
}

static ssize_t read_full(int fd, unsigned char *p, size_t n) {
	size_t got = 0;
	while (got < n) {
		ssize_t r = read(fd, p + got, n - got);
		if (r < 0 && errno == EINTR)
			continue;
		if (r < 0)
			return -1;
		if (r == 0)
			break;
		got += (size_t)r;
	}
	return (ssize_t)got;
}

/* Exports artifact `i`: its SHA-256 and size in one pass, then the header
 * and the bytes in a second. A file that changes between the passes is
 * sent as it then is, and the host's measurement will differ from the
 * claim. */
static void export(size_t i) {
	const char *path = exports_[i];
	int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	struct stat st;
	if (fd < 0 || fstat(fd, &st) || !S_ISREG(st.st_mode)) {
		text('M', "%zu %s", i, fd < 0 ? strerror(errno) : "not a regular file");
		if (fd >= 0)
			close(fd);
		return;
	}
	struct sha256 s;
	sha256_init(&s);
	uint64_t size = 0;
	for (;;) {
		ssize_t n = read_full(fd, chunk, sizeof chunk);
		if (n < 0) {
			text('M', "%zu read: %s", i, strerror(errno));
			close(fd);
			return;
		}
		if (n == 0)
			break;
		sha256_update(&s, chunk, (size_t)n);
		size += (uint64_t)n;
		heartbeat();
	}
	char hex[65];
	sha256_hex(&s, hex);
	if (lseek(fd, 0, SEEK_SET) != 0) {
		text('M', "%zu seek: %s", i, strerror(errno));
		close(fd);
		return;
	}
	int sock = vsock_connect(EXPORT_PORT);
	if (sock < 0) {
		text('M', "%zu cannot connect to the export port", i);
		close(fd);
		return;
	}
	char head[160];
	int hn = snprintf(head, sizeof head, "playpen-export %zu %" PRIu64 " %s\n", i, size, hex);
	int ok = send_all(sock, head, (size_t)hn) == 0;
	uint64_t left = size;
	while (ok && left > 0) {
		size_t want = left < sizeof chunk ? (size_t)left : sizeof chunk;
		ssize_t n = read_full(fd, chunk, want);
		if (n <= 0)
			break;
		ok = send_all(sock, chunk, (size_t)n) == 0;
		left -= (uint64_t)n;
		heartbeat();
	}
	close(fd);
	/* The host keeps an export only at the close (a byte after the size,
	 * however late, fails it), and then answers on the control
	 * connection. */
	close(sock);
	char yes[32], no[32];
	snprintf(yes, sizeof yes, "x %zu ok", i);
	snprintf(no, sizeof no, "x %zu no", i);
	if (!ok || wait_line(ctl, 30, yes, no))
		say("export %zu was not acknowledged", i);
}

int main(void) {
	signal(SIGPIPE, SIG_IGN);
	clock_gettime(CLOCK_MONOTONIC, &last_send);
	ctl = vsock_connect(CONTROL_PORT);
	if (ctl < 0) {
		say("cannot connect to the host's control port %d", CONTROL_PORT);
		return 1;
	}
	text('R', "playpen-agent 1");
	const char *why = read_request();
	if (why) {
		text('A', "request: %s", why);
		goto done;
	}
	if (input_) {
		mkdir(INPUT_DIR, 0755);
		if (mount(input_, INPUT_DIR, "ext4", MS_RDONLY | MS_NOSUID | MS_NODEV, NULL)) {
			text('A', "cannot mount %s read-only at %s: %s", input_, INPUT_DIR, strerror(errno));
			goto done;
		}
	}
	int status = run();
	if (status < 0)
		goto done;
	if (WIFEXITED(status))
		text('X', "exit %d", WEXITSTATUS(status));
	else if (WIFSIGNALED(status))
		text('X', "signal %d", WTERMSIG(status));
	for (size_t i = 0; i < exportc_; i++)
		export(i);
done:
	frame('D', NULL, 0);
	if (ctl < 0 || wait_line(ctl, 10, "ok", NULL)) {
		say("DONE was not acknowledged");
		return 1;
	}
	return 0;
}
