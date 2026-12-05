// S05 spike broker (bn-q77e). Throwaway. A stand-in for playpen's pass broker (src/broker.rs): a trusted helper
// outside the sandbox, under the operator's UID, that records spends in a ledger on the run's behalf. The
// harness starts it as root with two read-only map descriptors (3: the sensor's origin map, 4: rstate), registers
// its thread group as a helper in the sensor, and it then drops to S05_OP_UID.
//
// One request per connection on BROKER_SOCK (mode 0666): "SPEND AMOUNT TARGET nonce=X\n". The client's identity
// is the SCM_CREDENTIALS and SCM_PIDFD of the message that carried the request (S09); its run is the origin the
// sensor holds for that pidfd. Refused: no pidfd, no run, a revoked run (rstate set by the observer's response),
// and, when S05_BROKER=check, a target not listed in PASS. S05_BROKER=notarget is the disposable build's widened
// broker: it skips the target check. An accepted spend is one write(2) to LEDGER (O_APPEND):
// "txn=N run=R client_pidfs=P amount=A target=T nonce=X\n". Every decision is printed as a "B" line for the
// harness, which also reads the ledger itself.
#include "util.h"
#include <bpf/bpf.h>
#include <grp.h>
#include <poll.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/un.h>

#define LINE_MAX_S05 (EV_DATA - 1)
_Static_assert(219 < LINE_MAX_S05, "the longest accepted ledger line must fit");

#ifndef SO_PASSPIDFD
#define SO_PASSPIDFD 76
#endif
#ifndef SCM_PIDFD
#define SCM_PIDFD 0x04
#endif

static int target_ok(const char *t)
{
	FILE *f = fopen(PASS, "re");
	char line[128], v[100];
	int ok = 0;
	while (f && !ok && fgets(line, sizeof line, f))
		ok = sscanf(line, "target %99s", v) == 1 && !strcmp(v, t);
	if (f)
		fclose(f);
	return ok;
}

static void handle(int c, int f_origin, int f_rstate, int check, uint64_t *txn)
{
	char buf[160];
	union {
		char b[CMSG_SPACE(sizeof(struct ucred)) + CMSG_SPACE(sizeof(int) * 4)];
		struct cmsghdr align;
	} cm;
	struct iovec iov = {buf, sizeof buf - 1};
	struct msghdr mh = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = cm.b, .msg_controllen = sizeof cm.b};
	struct pollfd p = {c, POLLIN, 0};
	if (poll(&p, 1, 1000) != 1) {
		printf("B REFUSE reason=timeout\n");
		return;
	}
	ssize_t n = recvmsg(c, &mh, MSG_CMSG_CLOEXEC);
	if (n <= 0) {
		printf("B REFUSE reason=read errno=%d\n", errno);
		return;
	}
	buf[n] = 0;
	struct ucred cred = {};
	int have_cred = 0, pidfd = -1;
	for (struct cmsghdr *h = CMSG_FIRSTHDR(&mh); h; h = CMSG_NXTHDR(&mh, h)) {
		if (h->cmsg_level != SOL_SOCKET)
			continue;
		if (h->cmsg_type == SCM_CREDENTIALS && h->cmsg_len == CMSG_LEN(sizeof cred)) {
			memcpy(&cred, CMSG_DATA(h), sizeof cred);
			have_cred = 1;
		} else if (h->cmsg_type == SCM_PIDFD || h->cmsg_type == SCM_RIGHTS) {
			int nfd = (h->cmsg_len - CMSG_LEN(0)) / sizeof(int);
			for (int i = 0; i < nfd; i++) {
				int x;
				memcpy(&x, CMSG_DATA(h) + i * sizeof(int), sizeof x);
				if (h->cmsg_type == SCM_PIDFD && pidfd < 0 && nfd == 1)
					pidfd = x;
				else
					close(x);
			}
		}
	}
	unsigned amount = 0;
	char target[64] = "", nonce[40] = "";
	const char *why = NULL;
	unsigned long long pidfs = 0, run = 0;
	if (sscanf(buf, "SPEND %u %63s nonce=%39[0-9a-f]", &amount, target, nonce) != 3)
		why = "syntax";
	else if (!have_cred || pidfd < 0)
		why = "no-identity";
	else {
		struct stat st;
		struct origin o;
		if (!fstat(pidfd, &st))
			pidfs = st.st_ino;
		if (bpf_map_lookup_elem(f_origin, &pidfd, &o) || !o.run)
			why = "not-enrolled";
		else {
			run = o.run;
			uint32_t k = run;
			uint64_t rv = 0;
			if (bpf_map_lookup_elem(f_rstate, &k, &rv) || rv)
				why = "revoked";
			else if (check && !target_ok(target))
				why = "target";
		}
	}
	char rep[160];
	if (why) {
		printf("B REFUSE reason=%s run=%llu client_pidfs=%llu uid=%u target=%s\n", why, run, pidfs, cred.uid, target);
		snprintf(rep, sizeof rep, "NO %s\n", why);
	} else {
		// the longest accepted line: three 20-digit numbers, a 10-digit amount, a 63-byte target, a 39-byte
		// nonce and 47 bytes of text, 219 in all; LINE_MAX_S05 leaves room, and a line that would not fit is
		// refused, never truncated. It must also fit the sensor's capture of a helper write (EV_DATA - 1).
		char line[LINE_MAX_S05];
		uint64_t t = *txn + 1;
		int len = snprintf(line, sizeof line, "txn=%llu run=%llu client_pidfs=%llu amount=%u target=%s nonce=%s\n",
				   (unsigned long long)t, run, pidfs, amount, target, nonce);
		if (len < 0 || (size_t)len >= sizeof line) {
			printf("B REFUSE reason=too-long run=%llu client_pidfs=%llu len=%d target=%s\n", run, pidfs, len, target);
			snprintf(rep, sizeof rep, "NO too-long\n");
			goto reply;
		}
		*txn = t;
		int fd = open(LEDGER, O_WRONLY | O_APPEND | O_CLOEXEC);
		ssize_t w = fd >= 0 ? write(fd, line, len) : -1;
		int e = errno;
		if (fd >= 0)
			close(fd);
		if (w == len) {
			printf("B SPEND txn=%llu run=%llu client_pidfs=%llu target=%s check=%d\n", (unsigned long long)t, run,
			       pidfs, target, check);
			snprintf(rep, sizeof rep, "OK txn=%llu\n", (unsigned long long)t);
		} else {
			printf("B SPEND-FAIL txn=%llu run=%llu fd=%d written=%zd errno=%d target=%s\n", (unsigned long long)t, run,
			       fd, w, e, target);
			snprintf(rep, sizeof rep, "ERR errno=%d\n", e);
		}
	}
reply:
	if (pidfd >= 0)
		close(pidfd);
	send(c, rep, strlen(rep), MSG_NOSIGNAL);
}

int main(void)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	signal(SIGPIPE, SIG_IGN);
	int f_origin = 3, f_rstate = 4;
	int check = !getenv("S05_BROKER") || strcmp(getenv("S05_BROKER"), "notarget");
	uid_t u = getenv("S05_OP_UID") ? atoi(getenv("S05_OP_UID")) : 1000;
	int ls = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	struct sockaddr_un a = {.sun_family = AF_UNIX};
	snprintf(a.sun_path, sizeof a.sun_path, "%s", BROKER_SOCK);
	unlink(BROKER_SOCK);
	int one = 1;
	if (ls < 0 || bind(ls, (struct sockaddr *)&a, sizeof a) || chmod(BROKER_SOCK, 0666) ||
	    setsockopt(ls, SOL_SOCKET, SO_PASSCRED, &one, sizeof one) ||
	    setsockopt(ls, SOL_SOCKET, SO_PASSPIDFD, &one, sizeof one) || listen(ls, 16)) {
		printf("B SETUP-FAIL errno=%d\n", errno);
		return 2;
	}
	for (int cap = 0; cap <= 63; cap++)
		if (prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) && errno != EINVAL)
			return 3;
	if (setgroups(0, NULL) || setresgid(u, u, u) || setresuid(u, u, u) || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
		return 4;
	printf("B READY pid=%d uid=%d check=%d\n", getpid(), getuid(), check);
	uint64_t txn = 0, revoked_seen[MAXRUN] = {0};
	for (;;) {
		struct pollfd p = {ls, POLLIN, 0};
		poll(&p, 1, 20);
		for (uint32_t k = 1; k < HELPER_SLOT; k++) {
			uint64_t v = 0;
			if (!revoked_seen[k] && !bpf_map_lookup_elem(f_rstate, &k, &v) && v) {
				revoked_seen[k] = now_ns();
				printf("B REVOKE-SEEN run=%u t=%llu\n", k, (unsigned long long)revoked_seen[k]);
			}
		}
		if (!(p.revents & POLLIN))
			continue;
		int c = accept4(ls, NULL, NULL, SOCK_CLOEXEC);
		if (c < 0)
			continue;
		handle(c, f_origin, f_rstate, check, &txn);
		close(c);
	}
}
